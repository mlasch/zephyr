/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Server side of the post-quantum/traditional hybrid key exchange
 * mlkem768x25519-sha256, see draft-ietf-sshm-mlkem-hybrid-kex.
 */

#include <zephyr/logging/log.h>
LOG_MODULE_DECLARE(ssh, CONFIG_SSH_LOG_LEVEL);

#include "ssh_kex.h"

#include <mlkem_native.h>
#include <psa/crypto.h>

#define X25519_LEN 32
#define SHA256_LEN 32

/* C_INIT = ML-KEM public key || X25519 public key */
#define C_INIT_LEN  (MLKEM768_PUBLICKEYBYTES + X25519_LEN)
/* S_REPLY = ML-KEM ciphertext || X25519 public key */
#define S_REPLY_LEN (MLKEM768_CIPHERTEXTBYTES + X25519_LEN)

BUILD_ASSERT(MLK_CONFIG_PARAMETER_SET == 768);

static int x25519_agree(const uint8_t *remote_pub, uint8_t *local_pub, uint8_t *secret)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = PSA_KEY_ID_NULL;
	psa_status_t status;
	size_t len;

	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
	psa_set_key_bits(&attr, 255);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);

	status = psa_generate_key(&attr, &key);
	psa_reset_key_attributes(&attr);
	if (status != PSA_SUCCESS) {
		NET_ERR("genkey curve25519 failed: %d", status);
		return -EIO;
	}

	status = psa_export_public_key(key, local_pub, X25519_LEN, &len);
	if (status == PSA_SUCCESS) {
		status = psa_raw_key_agreement(PSA_ALG_ECDH, key, remote_pub, X25519_LEN, secret,
					       X25519_LEN, &len);
	}

	psa_destroy_key(key);

	if (status != PSA_SUCCESS) {
		NET_ERR("ecdh compute shared failed: %d", status);
		return -EIO;
	}

	return 0;
}

int ssh_kex_mlkem_gen_shared_secret(struct ssh_transport *transport,
				    const struct ssh_string *c_init)
{
	/* K_PQ || K_CL */
	uint8_t secrets[MLKEM768_BYTES + X25519_LEN];
	psa_status_t status;
	uint8_t *s_reply;
	size_t hash_len;
	int ret;

	if (c_init->len != C_INIT_LEN) {
		NET_ERR("Length error");
		return -EINVAL;
	}

	transport->hybrid_reply = ssh_payload_string_alloc(&transport->kex_heap, NULL, S_REPLY_LEN);
	transport->shared_secret = ssh_payload_string_alloc(&transport->kex_heap, NULL, SHA256_LEN);
	if (transport->hybrid_reply == NULL || transport->shared_secret == NULL) {
		return -ENOMEM;
	}

	s_reply = (uint8_t *)transport->hybrid_reply->data;

	/* This also does the encapsulation key check of FIPS 203, section 7.2 */
	ret = mlkem_enc(s_reply, secrets, c_init->data);
	if (ret != 0) {
		NET_ERR("ML-KEM encapsulation failed: %d", ret);
		ret = (ret == MLK_ERR_OUT_OF_MEMORY) ? -ENOMEM : -EINVAL;
		goto exit;
	}

	ret = x25519_agree(&c_init->data[MLKEM768_PUBLICKEYBYTES],
			   &s_reply[MLKEM768_CIPHERTEXTBYTES], &secrets[MLKEM768_BYTES]);
	if (ret != 0) {
		goto exit;
	}

	/* K = HASH(K_PQ || K_CL) */
	status = psa_hash_compute(PSA_ALG_SHA_256, secrets, sizeof(secrets),
				  (uint8_t *)transport->shared_secret->data, SHA256_LEN, &hash_len);
	if (status != PSA_SUCCESS) {
		NET_ERR("shared secret hash failed: %d", status);
		ret = -EIO;
	}

exit:
	ssh_zeroize(secrets, sizeof(secrets));

	return ret;
}
