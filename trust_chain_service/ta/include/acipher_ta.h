// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2018, Linaro Limited
 */

#ifndef __ACIPHER_TA_H__
#define __ACIPHER_TA_H__

// 操作码定义
#define OPCODE_CONTRIBUTE_DATA    1    // 贡献数据操作
#define OPCODE_QUERY_STATUS       2    // 查询状态操作
#define OPCODE_GET_BLOCK_INFO     3    // 获取区块信息操作
#define OPCODE_VERIFY_SIGNATURE   4    // 验证签名操作
#define OPCODE_GET_STATISTICS     5    // 获取统计信息操作

// 响应状态码
#define RESPONSE_SUCCESS      0    // 成功
#define RESPONSE_ERROR        1    // 错误
#define RESPONSE_INVALID_OPCODE   2    // 无效操作
#define RESPONSE_INVALID_DATA 3    // 无效数据

// 在文件开头添加结构体定义
struct contribute_data {
    uint32_t RepID;                    // 32位整数
    char op[32];                       // 操作字符串
    unsigned char op_key[512];        // PKCS#8格式公钥
    unsigned char contribute_hash[32]; // 256位哈希值
    unsigned char signature[256];      // RSA 2048签名值
};


struct contribute_block {
    unsigned char parent_hash[32]; // 父区块哈希值
    char op[32];                       // 操作字符串
    unsigned char op_key[512];        // PKCS#8格式公钥
    unsigned char contribute_hash[32]; // 256位哈希值
    unsigned char tee_timestamp[32];      // 时间戳
    unsigned char tee_signature[256];     // tee 的签名值
};



/* UUID of the acipher example trusted application */
#define TA_ACIPHER_UUID \
	{ 0xa734eed9, 0xd6a1, 0x4244, { \
		0xaa, 0x50, 0x7c, 0x99, 0x71, 0x9e, 0x7b, 0x7b } }

/*
 * in	params[0].value.a key size
 */
#define TA_ACIPHER_CMD_GEN_KEY		0
#define TA_ACIPHER_CMD_ENCRYPT		1



// 在现有命令定义后添加
#define TA_ACIPHER_CMD_GEN_SHA256	4

/*
 * in	params[1].memref  input
 * out	params[2].memref  output
 */

#define TA_SECURE_STORAGE_CMD_WRITE_RAW	5
#define TA_SECURE_STORAGE_CMD_READ_RAW 6
#define TA_SECURE_STORAGE_CMD_DELETE_RAW 7


#define TA_ACIPHER_CMD_SEND_CONTRIBUTE_DATA	20

#define TA_ACIPHER_CMD_TEST_TA_FUN 88

#endif /* __ACIPHER_TA_H */
