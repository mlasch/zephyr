/*
 * Copyright (c) 2024 Grant Ramsay <grant.ramsay@hotmail.com>
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Header file for the SSH shell backend.
 * @ingroup shell_ssh
 */

#ifndef ZEPHYR_INCLUDE_SHELL_SHELL_SSH_H_
#define ZEPHYR_INCLUDE_SHELL_SHELL_SSH_H_

#include <zephyr/net/socket.h>
#include <zephyr/net/ssh/server.h>
#include <zephyr/shell/shell.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @defgroup shell_ssh SSH shell backend
 * @ingroup shell_backends
 * @brief Shell access over an SSH connection.
 * @{
 */

/** Maximum password length supported by the shell SSH transport. */
#define SHELL_SSH_MAX_PASSWORD_LEN 32

/** @cond INTERNAL_HIDDEN */

struct ssh_channel;
struct shell_ssh;

/** @endcond */

/** @brief SSH password storage. */
struct shell_ssh_passwd {
	/** Buffer to hold the password. */
	char buf[SHELL_SSH_MAX_PASSWORD_LEN + 1];
	/** Length of the password stored in the buffer. */
	size_t len;
};

/** @brief SSH transport user data.
 *
 * This structure holds the user data for the shell SSH transport. It is
 * passed to the transport event callback and can be used to store any
 * necessary context for the transport.
 */
struct shell_ssh_context {
	/** Shell instance associated with this transport. */
	const struct shell *sh;
	/** Shell SSH transport API. */
	struct shell_ssh *ssh;
	/** SSH channel associated with this transport. */
	struct ssh_channel *channel;
	/** SSH transport associated with this user data. */
	struct ssh_transport *transport;
	/** SSH server password storage */
	struct shell_ssh_passwd password;
	/** Instance of the SSH connection (could be client or server) */
	int ssh_instance;
	/** Is this context in use (server-side pool tracking) */
	bool in_use;
	/** Handler that has taken over the channel, NULL for a shell */
	ssh_channel_event_callback_t exec_callback;
	/** User data for @p exec_callback */
	void *exec_user_data;
};

/** @cond INTERNAL_HIDDEN */
extern const struct shell_transport_api shell_ssh_transport_api;
/** @endcond */

/** Helper macro to construct internal symbol names for a shell SSH transport instance. */
#define SHELL_SSH_GET_NAME(_name) _name##_shell_ssh

/**
 * @brief Define a shell SSH transport instance.
 *
 * This macro defines a shell transport backed by SSH. Use it together
 * with SHELL_DEFINE() to create a shell instance that is accessible
 * over SSH.
 *
 * @param _name  Name of the transport instance. This token is used to
 *               construct the internal symbol names.
 */
#define SHELL_SSH_DEFINE(_name)					\
	static struct shell_ssh SHELL_SSH_GET_NAME(_name);	\
	static struct shell_transport _name = {			\
		.api = &shell_ssh_transport_api,		\
		.ctx = &_name##_shell_ssh,			\
	}

/**
 * @brief SSH transport API
 */
struct shell_ssh {
	/** Transport handler */
	shell_transport_handler_t handler;
	/** SSH channel */
	struct ssh_channel *ssh_channel;
	/** Transport context */
	void *context;
	/** Is this transport in use */
	bool in_use;
};

#if defined(CONFIG_SSH_SERVER) || defined(__DOXYGEN__)
/**
 * @brief Set the handler for commands that clients run without a shell.
 *
 * This is what "ssh <host> <command>" does. Without a handler, the server
 * refuses such requests.
 *
 * The handler is called with an @ref SSH_CHANNEL_EVENT_REQUEST event of type
 * @ref SSH_CHANNEL_REQUEST_EXEC. If it returns 0, it takes over the channel: it
 * gets all further events of this channel, up to and including
 * @ref SSH_CHANNEL_EVENT_CLOSED, and has to close the channel when the command
 * is done. With any other return value the request is refused. The handler must
 * not call ssh_channel_request_result(), the server replies to the request.
 *
 * The handler runs in the thread of the SSH server and must not block.
 *
 * @param callback Handler, or NULL to refuse all commands.
 * @param user_data User-provided context pointer passed to @p callback.
 */
void shell_sshd_set_exec_callback(ssh_channel_event_callback_t callback, void *user_data);
#endif /* CONFIG_SSH_SERVER || __DOXYGEN__ */

/** @cond INTERNAL_HIDDEN */

#if defined(CONFIG_SSH_SERVER)
int shell_sshd_event_callback(struct ssh_server *ssh_server,
			      const struct ssh_server_event *event,
			      void *user_data);
int shell_sshd_transport_event_callback(struct ssh_transport *transport,
					const struct ssh_transport_event *event,
					void *user_data);
#endif /* CONFIG_SSH_SERVER */

/** @endcond */

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* ZEPHYR_INCLUDE_SHELL_SHELL_SSH_H_ */
