/*
 * Copyright The Zephyr Project Contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/ssh/client.h>
#include <zephyr/net/ssh/keygen.h>
#include <zephyr/net/ssh/server.h>
#include <zephyr/shell/shell_ssh.h>
#include <zephyr/ztest.h>

#define LOOPBACK_ADDR   "127.0.0.1"
#define USER_NAME       "test"
#define PASSWORD        "secret"
#define HOST_KEY_INDEX  0
#define SESSION_TIMEOUT K_SECONDS(10)

struct client_state {
	struct k_sem shell_reply;
	struct k_sem rx_data;
	struct ssh_channel *channel;
	int replies;
	bool shell_ok;
};

static struct client_state client;

static int client_channel_cb(struct ssh_channel *channel, const struct ssh_channel_event *event,
			     void *user_data)
{
	struct client_state *state = user_data;

	switch (event->type) {
	case SSH_CHANNEL_EVENT_OPEN_RESULT:
		return ssh_channel_request_shell(channel);

	case SSH_CHANNEL_EVENT_REQUEST_RESULT:
		/* ssh_channel_request_shell() sends a pty-req before the shell
		 * request, both wanting a reply, so the second reply is the
		 * result of the shell request.
		 */
		state->replies++;
		if (state->replies == 2) {
			state->channel = channel;
			state->shell_ok = event->channel_request_result.success;
			k_sem_give(&state->shell_reply);
		}
		break;

	case SSH_CHANNEL_EVENT_RX_DATA_READY:
		/* Received data is never read, so the server runs out of
		 * channel window once the client buffer is full.
		 */
		k_sem_give(&state->rx_data);
		break;

	default:
		break;
	}

	return 0;
}

/* Data that needs several channel windows in both directions */
#define EXEC_DATA_SIZE (5 * CONFIG_SSH_CHANNEL_BUF_SIZE + 7)

/* Client side of a command */
static struct {
	const char *command;
	struct k_sem reply;
	struct k_sem closed;
	struct ssh_channel *channel;
	bool accepted;
	uint8_t output[64];
	size_t output_len;
	uint32_t exit_status;
	bool got_exit_status;
} exec_client;

/* Server side of a command */
static struct {
	struct k_sem input;
	struct k_sem closed;
	struct ssh_channel *channel;
	size_t received;
} exec_server;

static int exec_client_channel_cb(struct ssh_channel *channel,
				  const struct ssh_channel_event *event, void *user_data)
{
	ARG_UNUSED(user_data);

	switch (event->type) {
	case SSH_CHANNEL_EVENT_OPEN_RESULT:
		return ssh_channel_request_exec(channel, exec_client.command);

	case SSH_CHANNEL_EVENT_REQUEST_RESULT:
		exec_client.channel = channel;
		exec_client.accepted = event->channel_request_result.success;
		k_sem_give(&exec_client.reply);
		break;

	case SSH_CHANNEL_EVENT_REQUEST:
		if (event->channel_request.type == SSH_CHANNEL_REQUEST_EXIT_STATUS) {
			exec_client.exit_status = event->channel_request.exit_status;
			exec_client.got_exit_status = true;
		}
		break;

	case SSH_CHANNEL_EVENT_RX_DATA_READY: {
		int len = ssh_channel_read(channel, &exec_client.output[exec_client.output_len],
					   sizeof(exec_client.output) - exec_client.output_len);

		if (len > 0) {
			exec_client.output_len += len;
		}
		break;
	}

	case SSH_CHANNEL_EVENT_CLOSED:
		k_sem_give(&exec_client.closed);
		break;

	default:
		break;
	}

	return 0;
}

static int exec_server_cb(struct ssh_channel *channel, const struct ssh_channel_event *event,
			  void *user_data)
{
	static const char expected[] = "receive now";

	zexpect_equal_ptr(user_data, &exec_server);

	switch (event->type) {
	case SSH_CHANNEL_EVENT_REQUEST:
		zexpect_equal(event->channel_request.type, SSH_CHANNEL_REQUEST_EXEC);
		if (event->channel_request.command_len != sizeof(expected) - 1 ||
		    memcmp(event->channel_request.command, expected, sizeof(expected) - 1) != 0) {
			return -ENOENT;
		}
		exec_server.channel = channel;
		break;

	case SSH_CHANNEL_EVENT_RX_DATA_READY:
		k_sem_give(&exec_server.input);
		break;

	case SSH_CHANNEL_EVENT_CLOSED:
		k_sem_give(&exec_server.closed);
		break;

	default:
		break;
	}

	return 0;
}

static int client_transport_cb(struct ssh_transport *transport,
			       const struct ssh_transport_event *event, void *user_data)
{
	switch (event->type) {
	case SSH_TRANSPORT_EVENT_SERVICE_ACCEPTED:
		return ssh_transport_auth_password(transport, USER_NAME, PASSWORD);

	case SSH_TRANSPORT_EVENT_AUTHENTICATE_RESULT:
		if (!event->authenticate_result.success) {
			k_sem_give(&client.shell_reply);
			k_sem_give(&exec_client.reply);
			return -EPERM;
		}

		return ssh_transport_channel_open(transport,
						  user_data == &exec_client ?
						  exec_client_channel_cb : client_channel_cb,
						  user_data == &exec_client ?
						  user_data : &client);

	default:
		break;
	}

	return 0;
}

static void server_addr(struct net_sockaddr_in *addr)
{
	memset(addr, 0, sizeof(*addr));
	addr->sin_family = NET_AF_INET;
	addr->sin_port = net_htons(CONFIG_SSH_PORT);
	zassert_equal(zsock_inet_pton(NET_AF_INET, LOOPBACK_ADDR, &addr->sin_addr), 1);
}

static bool open_shell_session(struct ssh_client *sshc)
{
	struct net_sockaddr_in addr;

	server_addr(&addr);

	client.channel = NULL;
	client.replies = 0;
	client.shell_ok = false;
	k_sem_reset(&client.shell_reply);
	k_sem_reset(&client.rx_data);

	zassert_ok(ssh_client_start(sshc, USER_NAME, (struct net_sockaddr *)&addr, -1,
				    client_transport_cb, NULL));
	zassert_ok(k_sem_take(&client.shell_reply, SESSION_TIMEOUT),
		   "No reply to the shell request");

	return client.shell_ok;
}

static void close_session(struct ssh_client *sshc)
{
	zassert_ok(ssh_client_stop(sshc));

	/* Let the server handle the disconnect and the shell thread exit */
	k_sleep(K_SECONDS(1));
}

/* A client that disconnects as soon as its shell request is accepted
 * closes the channel before the server shell has printed its prompt.
 */
ZTEST(shell_ssh, test_close_before_shell_output)
{
	struct ssh_client *sshc = ssh_client_instance(0);

	zassert_true(open_shell_session(sshc), "Shell session failed");
	close_session(sshc);

	zexpect_true(open_shell_session(sshc), "Shell session after a closed one failed");
	close_session(sshc);
}

/* A client that stops reading and then disconnects must not leave the
 * server shell instance unusable for the next session.
 */
ZTEST(shell_ssh, test_close_while_output_pending)
{
	static const char cmd[] = "help\r";
	struct ssh_client *sshc = ssh_client_instance(0);

	zassert_true(open_shell_session(sshc), "First shell session failed");

	/* The shell discards input that arrives before it has started, so
	 * wait for its prompt first.
	 */
	zassert_ok(k_sem_take(&client.rx_data, SESSION_TIMEOUT), "No shell prompt");

	/* The output is longer than the channel window of the client and
	 * the TX buffer of the server together, and the client never reads
	 * it, so the server shell thread ends up waiting for room to write.
	 */
	for (int i = 0; i < 8; i++) {
		zassert_equal(ssh_channel_write(client.channel, cmd, sizeof(cmd) - 1),
			      sizeof(cmd) - 1);
	}

	k_sleep(K_SECONDS(1));
	close_session(sshc);

	zexpect_true(open_shell_session(sshc), "Shell session after a stalled client failed");
	close_session(sshc);
}

static bool exec_command(struct ssh_client *sshc, const char *command)
{
	struct net_sockaddr_in addr;

	server_addr(&addr);

	memset(&exec_client, 0, sizeof(exec_client));
	memset(&exec_server, 0, sizeof(exec_server));
	k_sem_init(&exec_client.reply, 0, 1);
	k_sem_init(&exec_client.closed, 0, 1);
	k_sem_init(&exec_server.input, 0, 1);
	k_sem_init(&exec_server.closed, 0, 1);
	exec_client.command = command;

	zassert_ok(ssh_client_start(sshc, USER_NAME, (struct net_sockaddr *)&addr, -1,
				    client_transport_cb, &exec_client));
	zassert_ok(k_sem_take(&exec_client.reply, SESSION_TIMEOUT), "No reply to the command");

	return exec_client.accepted;
}

/* Commands are refused as long as nobody handles them */
ZTEST(shell_ssh, test_exec_without_handler)
{
	struct ssh_client *sshc = ssh_client_instance(0);

	zexpect_false(exec_command(sshc, "receive now"), "Command accepted without a handler");
	close_session(sshc);
}

/* The handler sees the command and can refuse it, which leaves the server
 * usable for a shell.
 */
ZTEST(shell_ssh, test_exec_refused_by_handler)
{
	struct ssh_client *sshc = ssh_client_instance(0);

	shell_sshd_set_exec_callback(exec_server_cb, &exec_server);
	zexpect_false(exec_command(sshc, "something else"), "Unknown command accepted");
	close_session(sshc);

	zexpect_true(open_shell_session(sshc), "Shell session after a refused command failed");
	close_session(sshc);
}

/* Send data to a command, which replies with text and an exit status and
 * closes the channel right away.
 */
ZTEST(shell_ssh, test_exec)
{
	static const char reply[] = "all received";
	static uint8_t exec_data[EXEC_DATA_SIZE];
	struct ssh_client *sshc = ssh_client_instance(0);
	size_t sent = 0;

	shell_sshd_set_exec_callback(exec_server_cb, &exec_server);
	zassert_true(exec_command(sshc, "receive now"), "Command refused");

	for (size_t i = 0; i < sizeof(exec_data); i++) {
		exec_data[i] = i * 31 + (i >> 8);
	}

	while (exec_server.received < sizeof(exec_data)) {
		uint8_t buf[50];
		int len;

		len = ssh_channel_write(exec_client.channel, &exec_data[sent],
					sizeof(exec_data) - sent);
		zassert_true(len >= 0, "Write failed (%d)", len);
		sent += len;

		zassert_ok(k_sem_take(&exec_server.input, SESSION_TIMEOUT),
			   "Stalled after %zu bytes", exec_server.received);
		while ((len = ssh_channel_read(exec_server.channel, buf, sizeof(buf))) > 0) {
			zassert_true(exec_server.received + len <= sizeof(exec_data));
			zassert_mem_equal(buf, &exec_data[exec_server.received], len);
			exec_server.received += len;
		}
	}

	zassert_equal(ssh_channel_write(exec_server.channel, reply, sizeof(reply) - 1),
		      sizeof(reply) - 1);
	zassert_ok(ssh_channel_exit_status(exec_server.channel, 42));
	zassert_ok(ssh_channel_close(exec_server.channel));

	zassert_ok(k_sem_take(&exec_client.closed, SESSION_TIMEOUT), "Channel not closed");
	zassert_ok(k_sem_take(&exec_server.closed, SESSION_TIMEOUT), "No closed event");
	zexpect_true(exec_client.got_exit_status, "No exit status");
	zexpect_equal(exec_client.exit_status, 42);
	zexpect_equal(exec_client.output_len, sizeof(reply) - 1);
	zexpect_mem_equal(exec_client.output, reply, sizeof(reply) - 1);
	close_session(sshc);

	zexpect_true(open_shell_session(sshc), "Shell session after a command failed");
	close_session(sshc);
}

static void test_before(void *fixture)
{
	ARG_UNUSED(fixture);

	shell_sshd_set_exec_callback(NULL, NULL);
}

static void *suite_setup(void)
{
	struct ssh_server *sshd = ssh_server_instance(0);
	struct net_sockaddr_in addr;

	zassert_not_null(sshd);
	zassert_not_null(ssh_client_instance(0));

	k_sem_init(&client.shell_reply, 0, 1);
	k_sem_init(&client.rx_data, 0, 1);

	zassert_ok(ssh_keygen(HOST_KEY_INDEX, SSH_HOST_KEY_TYPE_RSA, 2048),
		   "Failed to generate the host key");

	server_addr(&addr);
	zassert_ok(ssh_server_start(sshd, (struct net_sockaddr *)&addr, HOST_KEY_INDEX, USER_NAME,
				    PASSWORD, NULL, 0, shell_sshd_event_callback,
				    shell_sshd_transport_event_callback, NULL));
	k_sleep(K_MSEC(10));

	return NULL;
}

static void suite_teardown(void *fixture)
{
	ARG_UNUSED(fixture);

	zexpect_ok(ssh_server_stop(ssh_server_instance(0)));
}

ZTEST_SUITE(shell_ssh, NULL, suite_setup, test_before, NULL, suite_teardown);
