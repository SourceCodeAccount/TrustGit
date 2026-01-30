#ifndef OPTEE_RSA_SETS_H
#define OPTEE_RSA_SETS_H

#include <stdint.h>
#include <stddef.h>

// RSA密钥字段标识定义
#define RSA_FIELD_MODULUS        0x01
#define RSA_FIELD_PUB_EXPONENT   0x02
#define RSA_FIELD_PRIV_EXPONENT  0x03
#define RSA_FIELD_PRIME1         0x04
#define RSA_FIELD_PRIME2         0x05
#define RSA_FIELD_EXPONENT1      0x06
#define RSA_FIELD_EXPONENT2      0x07
#define RSA_FIELD_COEFFICIENT    0x08

// RSA密钥结构体
struct rsa_key_components {
	uint8_t *modulus;
	uint32_t modulus_len;
	uint8_t *public_exponent;
	uint32_t public_exponent_len;
	uint8_t *private_exponent;
	uint32_t private_exponent_len;
	uint8_t *prime1;
	uint32_t prime1_len;
	uint8_t *prime2;
	uint32_t prime2_len;
	uint8_t *exponent1;
	uint32_t exponent1_len;
	uint8_t *exponent2;
	uint32_t exponent2_len;
	uint8_t *coefficient;
	uint32_t coefficient_len;
};

// 函数声明
void parse_and_display_rsa_key(const uint8_t *key_buffer, size_t buffer_size);
int parse_rsa_key_buffer(const uint8_t *key_buffer, size_t buffer_size, struct rsa_key_components *key);
void free_rsa_key_components(struct rsa_key_components *key);
int rsa_key_revert_to_pkcs8(const uint8_t *key_buffer, size_t buffer_size);

#endif // OPTEE_RSA_SETS_H
