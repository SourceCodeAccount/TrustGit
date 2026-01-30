/*
 * Trust Git Tool Functions Header
 * Provides PKCS#8 RSA public key import and verification functionality
 */

#ifndef TRUST_GIT_TOOL_FUNS_H
#define TRUST_GIT_TOOL_FUNS_H

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h> 

TEE_Result import_pkcs8_rsa_public_key(const char *pem_data, TEE_ObjectHandle *public_key_obj);

// TEE签名函数
TEE_Result gen_tee_sig(const uint8_t *data, size_t data_len, uint8_t *signature, uint32_t *signature_len);

// 在文件末尾添加函数声明
TEE_Result get_tee_pubkey(const char *key_uuid, uint8_t **modulus, size_t *modulus_len,
                         uint8_t **exponent, size_t *exponent_len);

#endif /* TRUST_GIT_TOOL_FUNS_H */
