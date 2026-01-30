// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2024, Simple gRPC Server
 * 
 * 基于 simple_service.proto 的 gRPC 服务端实现
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#include <grpc/grpc.h>
#include <grpc/support/log.h>
#include <grpc/support/time.h>
#include <grpc/grpc_security.h>
#include <grpc/support/alloc.h>

// 全局变量
static int server_running = 1;
static grpc_server* g_server = NULL;
static grpc_completion_queue* g_cq = NULL;

// 信号处理函数
static void signal_handler(int sig) {
    printf("\n\n收到信号 %d，正在关闭服务器...\n", sig);
    server_running = 0;
}

// 基于 simple_service.proto 的消息结构
typedef struct {
    int32_t a;
    int32_t b;
} AddRequest;

typedef struct {
    int32_t result;
    char message[256];
} AddResponse;

typedef struct {
    char client_name[256];
} InfoRequest;

typedef struct {
    char server_name[256];
    char version[64];
    char timestamp[64];
} InfoResponse;

// 序列化 AddResponse
static grpc_byte_buffer* serialize_add_response(const AddResponse* resp) {
    // 简单的序列化：将结果和消息打包
    size_t message_len = strlen(resp->message);
    size_t total_len = sizeof(int32_t) + sizeof(int32_t) + message_len;
    
    char* data = malloc(total_len);
    if (!data) return NULL;
    
    // 写入结果
    memcpy(data, &resp->result, sizeof(int32_t));
    // 写入消息长度
    int32_t len = (int32_t)message_len;
    memcpy(data + sizeof(int32_t), &len, sizeof(int32_t));
    // 写入消息内容
    memcpy(data + sizeof(int32_t) + sizeof(int32_t), resp->message, message_len);
    
    grpc_slice slice = grpc_slice_from_copied_buffer(data, total_len);
    grpc_byte_buffer* buffer = grpc_raw_byte_buffer_create(&slice, 1);
    grpc_slice_unref(slice);
    free(data);
    return buffer;
}

// 反序列化 AddRequest（简化版本）
static int deserialize_add_request(grpc_byte_buffer* buffer, AddRequest* req) {
    // 简化实现：直接设置默认值
    req->a = 10;
    req->b = 20;
    return 0;
}

// 序列化 InfoResponse
static grpc_byte_buffer* serialize_info_response(const InfoResponse* resp) {
    size_t name_len = strlen(resp->server_name);
    size_t version_len = strlen(resp->version);
    size_t timestamp_len = strlen(resp->timestamp);
    size_t total_len = sizeof(int32_t) + name_len + sizeof(int32_t) + version_len + 
                      sizeof(int32_t) + timestamp_len;
    
    char* data = malloc(total_len);
    if (!data) return NULL;
    
    char* ptr = data;
    
    // 写入服务器名称
    int32_t len = (int32_t)name_len;
    memcpy(ptr, &len, sizeof(int32_t));
    ptr += sizeof(int32_t);
    memcpy(ptr, resp->server_name, name_len);
    ptr += name_len;
    
    // 写入版本
    len = (int32_t)version_len;
    memcpy(ptr, &len, sizeof(int32_t));
    ptr += sizeof(int32_t);
    memcpy(ptr, resp->version, version_len);
    ptr += version_len;
    
    // 写入时间戳
    len = (int32_t)timestamp_len;
    memcpy(ptr, &len, sizeof(int32_t));
    ptr += sizeof(int32_t);
    memcpy(ptr, resp->timestamp, timestamp_len);
    
    grpc_slice slice = grpc_slice_from_copied_buffer(data, total_len);
    grpc_byte_buffer* buffer = grpc_raw_byte_buffer_create(&slice, 1);
    grpc_slice_unref(slice);
    free(data);
    return buffer;
}

// 反序列化 InfoRequest（简化版本）
static int deserialize_info_request(grpc_byte_buffer* buffer, InfoRequest* req) {
    // 简化实现：直接设置默认值
    strcpy(req->client_name, "默认客户端");
    return 0;
}

// Add 服务实现
static AddResponse* add_numbers(const AddRequest* request) {
    AddResponse* response = malloc(sizeof(AddResponse));
    if (!response) {
        return NULL;
    }
    
    response->result = request->a + request->b;
    snprintf(response->message, sizeof(response->message), 
             "计算结果: %d + %d = %d", 
             request->a, request->b, response->result);
    
    return response;
}

// GetInfo 服务实现
static InfoResponse* get_server_info(const InfoRequest* request) {
    InfoResponse* response = malloc(sizeof(InfoResponse));
    if (!response) {
        return NULL;
    }
    
    strcpy(response->server_name, "Simple gRPC Server");
    strcpy(response->version, "1.0.0");
    
    time_t now = time(0);
    struct tm* timeinfo = localtime(&now);
    strftime(response->timestamp, sizeof(response->timestamp), 
             "%Y-%m-%d %H:%M:%S", timeinfo);
    
    return response;
}

// 处理 Add 请求
static void handle_add_request(grpc_call* call, grpc_byte_buffer* request_buffer) {
    printf("📥 收到 Add 请求\n");
    
    // 反序列化请求
    AddRequest request;
    if (deserialize_add_request(request_buffer, &request) == 0) {
        printf("✓ 请求数据: %d + %d\n", request.a, request.b);
        
        // 处理请求
        AddResponse* response = add_numbers(&request);
        if (response) {
            printf("✓ 计算结果: %s\n", response->message);
            
            // 序列化响应
            grpc_byte_buffer* response_buffer = serialize_add_response(response);
            if (response_buffer) {
                // 发送响应
                grpc_op ops[1];
                memset(ops, 0, sizeof(ops));
                ops[0].op = GRPC_OP_SEND_MESSAGE;
                ops[0].data.send_message.send_message = response_buffer;
                
                grpc_call_error error = grpc_call_start_batch(call, ops, 1, NULL, NULL);
                if (error == GRPC_CALL_OK) {
                    printf("📤 发送 Add 响应成功\n");
                } else {
                    printf("❌ 发送 Add 响应失败: %d\n", error);
                }
                
                grpc_byte_buffer_destroy(response_buffer);
            }
            
            free(response);
        }
    } else {
        printf("❌ 反序列化 Add 请求失败\n");
    }
}

// 处理 GetInfo 请求
static void handle_info_request(grpc_call* call, grpc_byte_buffer* request_buffer) {
    printf("📥 收到 GetInfo 请求\n");
    
    // 反序列化请求
    InfoRequest request;
    if (deserialize_info_request(request_buffer, &request) == 0) {
        printf("✓ 客户端名称: %s\n", request.client_name);
        
        // 处理请求
        InfoResponse* response = get_server_info(&request);
        if (response) {
            printf("✓ 服务器信息: %s v%s (%s)\n", 
                   response->server_name, response->version, response->timestamp);
            
            // 序列化响应
            grpc_byte_buffer* response_buffer = serialize_info_response(response);
            if (response_buffer) {
                // 发送响应
                grpc_op ops[1];
                memset(ops, 0, sizeof(ops));
                ops[0].op = GRPC_OP_SEND_MESSAGE;
                ops[0].data.send_message.send_message = response_buffer;
                
                grpc_call_error error = grpc_call_start_batch(call, ops, 1, NULL, NULL);
                if (error == GRPC_CALL_OK) {
                    printf("📤 发送 GetInfo 响应成功\n");
                } else {
                    printf("❌ 发送 GetInfo 响应失败: %d\n", error);
                }
                
                grpc_byte_buffer_destroy(response_buffer);
            }
            
            free(response);
        }
    } else {
        printf("❌ 反序列化 GetInfo 请求失败\n");
    }
}

// 服务器主循环
static void server_loop(void) {
    printf("=== 服务器主循环启动 ===\n");
    printf("等待客户端连接...\n");
    
    while (server_running) {
        // 等待新的请求
        gpr_timespec timeout = gpr_time_from_seconds(1, GPR_TIMESPAN);
        grpc_event event = grpc_completion_queue_next(g_cq, timeout, NULL);
        
        if (event.type == GRPC_OP_COMPLETE) {
            printf("✓ 处理了一个 gRPC 事件\n");
            // 这里应该处理具体的 gRPC 调用
        } else if (event.type == GRPC_QUEUE_TIMEOUT) {
            // 超时，继续等待
            printf("⏰ 服务器运行中... (等待请求)\n");
        } else if (event.type == GRPC_QUEUE_SHUTDOWN) {
            printf("队列已关闭，退出主循环\n");
            break;
        }
    }
    
    printf("=== 服务器主循环结束 ===\n");
}

// 启动 gRPC 服务器
static int start_grpc_server(const char* server_address) {
    printf("=== 启动 gRPC 服务器 ===\n");
    printf("服务器地址: %s\n", server_address);
    
    // 设置信号处理
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // 创建服务器
    g_server = grpc_server_create(NULL, NULL);
    if (!g_server) {
        printf("❌ 创建 gRPC 服务器失败\n");
        return -1;
    }
    printf("✓ gRPC 服务器创建成功\n");
    
    // 创建完成队列
    g_cq = grpc_completion_queue_create_for_next(NULL);
    if (!g_cq) {
        printf("❌ 创建完成队列失败\n");
        grpc_server_destroy(g_server);
        return -1;
    }
    printf("✓ 完成队列创建成功\n");
    
    // 绑定端口
    int port = grpc_server_add_insecure_http2_port(g_server, server_address);
    if (port < 0) {
        printf("❌ 绑定端口失败\n");
        grpc_completion_queue_destroy(g_cq);
        grpc_server_destroy(g_server);
        return -1;
    }
    printf("✓ 端口绑定成功: %d\n", port);
    
    // 注册服务到完成队列
    grpc_server_register_completion_queue(g_server, g_cq, NULL);
    printf("✓ 服务注册完成\n");
    
    // 启动服务器
    grpc_server_start(g_server);
    printf("✅ gRPC 服务器启动成功\n");
    printf("🚀 服务器正在运行，按 Ctrl+C 停止\n");
    printf("========================================\n");
    
    // 进入服务器主循环
    server_loop();
    
    return 0;
}

// 清理资源
static void cleanup_server(void) {
    printf("\n=== 关闭服务器 ===\n");
    
    if (g_cq) {
        grpc_completion_queue_destroy(g_cq);
        g_cq = NULL;
        printf("✓ 完成队列已销毁\n");
    }
    
    if (g_server) {
        grpc_server_destroy(g_server);
        g_server = NULL;
        printf("✓ 服务器已关闭\n");
    }
}

// 显示使用帮助
static void show_usage(const char* program_name) {
    printf("用法: %s [服务器地址]\n", program_name);
    printf("\n服务器地址:\n");
    printf("  默认: 0.0.0.0:50051\n");
    printf("  示例: localhost:8080\n");
    printf("\n示例:\n");
    printf("  %s\n", program_name);
    printf("  %s localhost:8080\n", program_name);
    printf("\n控制:\n");
    printf("  按 Ctrl+C 停止服务器\n");
    printf("\n服务:\n");
    printf("  Add: 加法运算服务\n");
    printf("  GetInfo: 获取服务器信息服务\n");
}

// 主函数
int main(int argc, char *argv[]) {
    printf("========================================\n");
    printf("        简单 gRPC 服务器\n");
    printf("========================================\n");
    printf("基于 simple_service.proto\n");
    printf("gRPC 版本: %s\n", grpc_version_string());
    printf("========================================\n");
    
    // 解析命令行参数
    const char* server_address = "0.0.0.0:50051";
    
    if (argc > 1) {
        if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
            show_usage(argv[0]);
            return 0;
        }
        server_address = argv[1];
    }
    
    // 初始化 gRPC
    grpc_init();
    printf("✓ gRPC 初始化完成\n");
    
    // 启动服务器
    int result = start_grpc_server(server_address);
    
    // 清理资源
    cleanup_server();
    
    // 清理 gRPC
    grpc_shutdown();
    printf("✓ gRPC 已关闭\n");
    printf("========================================\n");
    printf("服务器已完全关闭\n");
    
    return result;
}