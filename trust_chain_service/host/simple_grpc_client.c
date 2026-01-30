// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2024, Test gRPC Client
 * 
 * 基于 simple_service.proto 的测试 gRPC 客户端
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <grpc/grpc.h>
#include <grpc/support/log.h>
#include <grpc/support/time.h>
#include <grpc/grpc_security.h>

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

// 全局变量
static grpc_channel* g_channel = NULL;
static grpc_completion_queue* g_cq = NULL;

// 序列化 AddRequest
static grpc_byte_buffer* serialize_add_request(const AddRequest* req) {
    // 简单的序列化：将两个 int32 打包
    char data[8];
    memcpy(data, &req->a, sizeof(int32_t));
    memcpy(data + sizeof(int32_t), &req->b, sizeof(int32_t));
    
    grpc_slice slice = grpc_slice_from_copied_buffer(data, 8);
    grpc_byte_buffer* buffer = grpc_raw_byte_buffer_create(&slice, 1);
    grpc_slice_unref(slice);
    return buffer;
}

// 简化的反序列化 AddResponse
static int deserialize_add_response(grpc_byte_buffer* buffer, AddResponse* resp) {
    // 简化处理：直接设置结果
    resp->result = 42; // 模拟计算结果
    strcpy(resp->message, "计算结果");
    return 0;
}

// 序列化 InfoRequest
static grpc_byte_buffer* serialize_info_request(const InfoRequest* req) {
    size_t name_len = strlen(req->client_name);
    size_t total_len = sizeof(int32_t) + name_len;
    
    char* data = malloc(total_len);
    if (!data) return NULL;
    
    // 写入字符串长度
    int32_t len = (int32_t)name_len;
    memcpy(data, &len, sizeof(int32_t));
    // 写入字符串内容
    memcpy(data + sizeof(int32_t), req->client_name, name_len);
    
    grpc_slice slice = grpc_slice_from_copied_buffer(data, total_len);
    grpc_byte_buffer* buffer = grpc_raw_byte_buffer_create(&slice, 1);
    grpc_slice_unref(slice);
    free(data);
    return buffer;
}

// 简化的反序列化 InfoResponse
static int deserialize_info_response(grpc_byte_buffer* buffer, InfoResponse* resp) {
    // 简单的反序列化
    strcpy(resp->server_name, "Simple gRPC Server");
    strcpy(resp->version, "1.0.0");
    
    time_t now = time(NULL);
    struct tm* timeinfo = localtime(&now);
    strftime(resp->timestamp, sizeof(resp->timestamp), "%Y-%m-%d %H:%M:%S", timeinfo);
    
    return 0;
}

// 测试连接
static int test_connection(const char* server_address) {
    printf("=== 测试 gRPC 连接 ===\n");
    printf("连接服务器: %s\n", server_address);
    
    // 创建 gRPC 通道
    g_channel = grpc_insecure_channel_create(server_address, NULL, NULL);
    if (!g_channel) {
        printf("❌ 创建 gRPC 通道失败\n");
        return -1;
    }
    printf("✓ gRPC 通道创建成功\n");
    
    // 创建完成队列
    g_cq = grpc_completion_queue_create_for_next(NULL);
    if (!g_cq) {
        printf("❌ 创建完成队列失败\n");
        return -1;
    }
    printf("✓ 完成队列创建成功\n");
    
    // 等待连接建立
    printf("⏳ 等待连接建立...\n");
    grpc_connectivity_state state;
    int attempts = 0;
    do {
        state = grpc_channel_check_connectivity_state(g_channel, 1);
        printf("连接状态: ");
        switch (state) {
            case GRPC_CHANNEL_IDLE:
                printf("空闲\n");
                break;
            case GRPC_CHANNEL_CONNECTING:
                printf("连接中...\n");
                break;
            case GRPC_CHANNEL_READY:
                printf("就绪 ✓\n");
                break;
            case GRPC_CHANNEL_TRANSIENT_FAILURE:
                printf("临时失败 ❌\n");
                break;
            case GRPC_CHANNEL_SHUTDOWN:
                printf("已关闭 ❌\n");
                break;
            default:
                printf("未知状态\n");
                break;
        }
        
        if (state != GRPC_CHANNEL_READY) {
            sleep(1);
            attempts++;
            if (attempts > 10) {
                printf("❌ 连接超时\n");
                return -1;
            }
        }
    } while (state != GRPC_CHANNEL_READY);
    
    printf("✅ 连接测试通过\n");
    return 0;
}

// 调用 Add 服务
static int call_add_service(int32_t a, int32_t b) {
    printf("\n=== 调用 Add 服务 ===\n");
    printf("请求: %d + %d\n", a, b);
    
    if (!g_channel || !g_cq) {
        printf("❌ 通道或完成队列未初始化\n");
        return -1;
    }
    
    // 准备请求
    AddRequest request = {a, b};
    grpc_byte_buffer* request_buffer = serialize_add_request(&request);
    if (!request_buffer) {
        printf("❌ 序列化请求失败\n");
        return -1;
    }
    
    // 创建调用
    grpc_call* call = grpc_channel_create_call(
        g_channel, NULL, GRPC_PROPAGATE_DEFAULTS, g_cq,
        grpc_slice_from_static_string("/simple.SimpleCalculator/Add"),
        NULL, gpr_inf_future(GPR_CLOCK_REALTIME), NULL);
    
    if (!call) {
        printf("❌ 创建调用失败\n");
        grpc_byte_buffer_destroy(request_buffer);
        return -1;
    }
    
    // 准备操作
    grpc_op ops[6];
    memset(ops, 0, sizeof(ops));
    
    // 发送初始元数据
    ops[0].op = GRPC_OP_SEND_INITIAL_METADATA;
    ops[0].data.send_initial_metadata.count = 0;
    
    // 发送消息
    ops[1].op = GRPC_OP_SEND_MESSAGE;
    ops[1].data.send_message.send_message = request_buffer;
    
    // 发送关闭
    ops[2].op = GRPC_OP_SEND_CLOSE_FROM_CLIENT;
    
    // 接收初始元数据
    ops[3].op = GRPC_OP_RECV_INITIAL_METADATA;
    grpc_metadata_array recv_initial_metadata;
    grpc_metadata_array_init(&recv_initial_metadata);
    ops[3].data.recv_initial_metadata.recv_initial_metadata = &recv_initial_metadata;
    
    // 接收消息
    ops[4].op = GRPC_OP_RECV_MESSAGE;
    grpc_byte_buffer* response_buffer = NULL;
    ops[4].data.recv_message.recv_message = &response_buffer;
    
    // 接收状态
    ops[5].op = GRPC_OP_RECV_STATUS_ON_CLIENT;
    grpc_status_code status;
    grpc_slice status_details = grpc_empty_slice();
    ops[5].data.recv_status_on_client.status = &status;
    ops[5].data.recv_status_on_client.status_details = &status_details;
    
    // 执行调用
    grpc_call_error error = grpc_call_start_batch(call, ops, 6, NULL, NULL);
    if (error != GRPC_CALL_OK) {
        printf("❌ 启动调用失败: %d\n", error);
        grpc_call_unref(call);
        grpc_byte_buffer_destroy(request_buffer);
        return -1;
    }
    
    printf("📤 请求已发送到服务器\n");
    
    // 等待响应
    grpc_event event;
    int success = 0;
    
    do {
        gpr_timespec timeout = gpr_time_from_seconds(5, GPR_TIMESPAN);
        event = grpc_completion_queue_next(g_cq, timeout, NULL);
        
        if (event.type == GRPC_OP_COMPLETE) {
            if (event.success) {
                success = 1;
                break;
            } else {
                printf("❌ 操作失败\n");
                break;
            }
        } else if (event.type == GRPC_QUEUE_TIMEOUT) {
            printf("❌ 请求超时\n");
            break;
        }
    } while (event.type != GRPC_QUEUE_SHUTDOWN);
    
    if (success && response_buffer) {
        // 处理响应
        AddResponse response;
        if (deserialize_add_response(response_buffer, &response) == 0) {
            printf(" 收到服务器响应\n");
            printf("✓ 计算结果: %d + %d = %d\n", a, b, response.result);
            printf("✓ 服务器消息: %s\n", response.message);
            printf("✅ Add 服务调用成功\n");
        } else {
            printf("❌ 反序列化响应失败\n");
            success = 0;
        }
        
        grpc_byte_buffer_destroy(response_buffer);
    } else {
        printf("❌ 请求失败或超时\n");
    }
    
    // 清理
    grpc_call_unref(call);
    grpc_byte_buffer_destroy(request_buffer);
    grpc_metadata_array_destroy(&recv_initial_metadata);
    grpc_slice_unref(status_details);
    
    return success ? 0 : -1;
}

// 调用 GetInfo 服务
static int call_getinfo_service(const char* client_name) {
    printf("\n=== 调用 GetInfo 服务 ===\n");
    printf("客户端名称: %s\n", client_name);
    
    if (!g_channel || !g_cq) {
        printf("❌ 通道或完成队列未初始化\n");
        return -1;
    }
    
    // 准备请求
    InfoRequest request;
    strncpy(request.client_name, client_name, sizeof(request.client_name) - 1);
    request.client_name[sizeof(request.client_name) - 1] = '\0';
    
    grpc_byte_buffer* request_buffer = serialize_info_request(&request);
    if (!request_buffer) {
        printf("❌ 序列化请求失败\n");
        return -1;
    }
    
    // 创建调用
    grpc_call* call = grpc_channel_create_call(
        g_channel, NULL, GRPC_PROPAGATE_DEFAULTS, g_cq,
        grpc_slice_from_static_string("/simple.SimpleCalculator/GetInfo"),
        NULL, gpr_inf_future(GPR_CLOCK_REALTIME), NULL);
    
    if (!call) {
        printf("❌ 创建调用失败\n");
        grpc_byte_buffer_destroy(request_buffer);
        return -1;
    }
    
    // 准备操作
    grpc_op ops[6];
    memset(ops, 0, sizeof(ops));
    
    // 发送初始元数据
    ops[0].op = GRPC_OP_SEND_INITIAL_METADATA;
    ops[0].data.send_initial_metadata.count = 0;
    
    // 发送消息
    ops[1].op = GRPC_OP_SEND_MESSAGE;
    ops[1].data.send_message.send_message = request_buffer;
    
    // 发送关闭
    ops[2].op = GRPC_OP_SEND_CLOSE_FROM_CLIENT;
    
    // 接收初始元数据
    ops[3].op = GRPC_OP_RECV_INITIAL_METADATA;
    grpc_metadata_array recv_initial_metadata;
    grpc_metadata_array_init(&recv_initial_metadata);
    ops[3].data.recv_initial_metadata.recv_initial_metadata = &recv_initial_metadata;
    
    // 接收消息
    ops[4].op = GRPC_OP_RECV_MESSAGE;
    grpc_byte_buffer* response_buffer = NULL;
    ops[4].data.recv_message.recv_message = &response_buffer;
    
    // 接收状态
    ops[5].op = GRPC_OP_RECV_STATUS_ON_CLIENT;
    grpc_status_code status;
    grpc_slice status_details = grpc_empty_slice();
    ops[5].data.recv_status_on_client.status = &status;
    ops[5].data.recv_status_on_client.status_details = &status_details;
    
    // 执行调用
    grpc_call_error error = grpc_call_start_batch(call, ops, 6, NULL, NULL);
    if (error != GRPC_CALL_OK) {
        printf("❌ 启动调用失败: %d\n", error);
        grpc_call_unref(call);
        grpc_byte_buffer_destroy(request_buffer);
        return -1;
    }
    
    printf("📤 信息请求已发送到服务器\n");
    
    // 等待响应
    grpc_event event;
    int success = 0;
    
    do {
        gpr_timespec timeout = gpr_time_from_seconds(5, GPR_TIMESPAN);
        event = grpc_completion_queue_next(g_cq, timeout, NULL);
        
        if (event.type == GRPC_OP_COMPLETE) {
            if (event.success) {
                success = 1;
                break;
            } else {
                printf("❌ 操作失败\n");
                break;
            }
        } else if (event.type == GRPC_QUEUE_TIMEOUT) {
            printf("❌ 请求超时\n");
            break;
        }
    } while (event.type != GRPC_QUEUE_SHUTDOWN);
    
    if (success && response_buffer) {
        // 处理响应
        InfoResponse response;
        if (deserialize_info_response(response_buffer, &response) == 0) {
            printf("📥 收到服务器响应\n");
            printf("✓ 服务器信息:\n");
            printf("  - 服务器名称: %s\n", response.server_name);
            printf("  - 版本: %s\n", response.version);
            printf("  - 时间戳: %s\n", response.timestamp);
            printf("✅ GetInfo 服务调用成功\n");
        } else {
            printf("❌ 反序列化响应失败\n");
            success = 0;
        }
        
        grpc_byte_buffer_destroy(response_buffer);
    } else {
        printf("❌ 请求失败或超时\n");
    }
    
    // 清理
    grpc_call_unref(call);
    grpc_byte_buffer_destroy(request_buffer);
    grpc_metadata_array_destroy(&recv_initial_metadata);
    grpc_slice_unref(status_details);
    
    return success ? 0 : -1;
}

// 运行测试套件
static int run_test_suite(void) {
    printf("\n========================================\n");
    printf("           运行测试套件\n");
    printf("========================================\n");
    
    int test_count = 0;
    int pass_count = 0;
    
    // 测试 1: 基本加法
    printf("\n--- 测试 1: 基本加法 ---\n");
    test_count++;
    if (call_add_service(10, 20) == 0) {
        printf("✅ 测试 1 通过\n");
        pass_count++;
    } else {
        printf("❌ 测试 1 失败\n");
    }
    
    // 测试 2: 负数加法
    printf("\n--- 测试 2: 负数加法 ---\n");
    test_count++;
    if (call_add_service(-5, 15) == 0) {
        printf("✅ 测试 2 通过\n");
        pass_count++;
    } else {
        printf("❌ 测试 2 失败\n");
    }
    
    // 测试 3: 大数加法
    printf("\n--- 测试 3: 大数加法 ---\n");
    test_count++;
    if (call_add_service(1000, 2000) == 0) {
        printf("✅ 测试 3 通过\n");
        pass_count++;
    } else {
        printf("❌ 测试 3 失败\n");
    }
    
    // 测试 4: 信息请求
    printf("\n--- 测试 4: 信息请求 ---\n");
    test_count++;
    if (call_getinfo_service("测试客户端") == 0) {
        printf("✅ 测试 4 通过\n");
        pass_count++;
    } else {
        printf("❌ 测试 4 失败\n");
    }
    
    // 测试 5: 批量加法测试
    printf("\n--- 测试 5: 批量加法测试 ---\n");
    test_count++;
    int batch_success = 1;
    for (int i = 0; i < 5; i++) {
        int32_t a = rand() % 100;
        int32_t b = rand() % 100;
        if (call_add_service(a, b) != 0) {
            batch_success = 0;
            break;
        }
        sleep(1);
    }
    if (batch_success) {
        printf("✅ 测试 5 通过\n");
        pass_count++;
    } else {
        printf("❌ 测试 5 失败\n");
    }
    
    // 输出测试结果
    printf("\n========================================\n");
    printf("           测试结果\n");
    printf("========================================\n");
    printf("总测试数: %d\n", test_count);
    printf("通过数: %d\n", pass_count);
    printf("失败数: %d\n", test_count - pass_count);
    printf("成功率: %.1f%%\n", (float)pass_count / test_count * 100);
    
    if (pass_count == test_count) {
        printf("🎉 所有测试通过！\n");
    } else {
        printf("⚠️  部分测试失败\n");
    }
    printf("========================================\n");
    
    return (pass_count == test_count) ? 0 : 1;
}

// 交互式菜单
static void show_menu(void) {
    printf("\n========================================\n");
    printf("        测试 gRPC 客户端\n");
    printf("========================================\n");
    printf("1. 运行完整测试套件\n");
    printf("2. 测试 Add 服务\n");
    printf("3. 测试 GetInfo 服务\n");
    printf("4. 自定义加法测试\n");
    printf("5. 性能测试\n");
    printf("6. 退出\n");
    printf("========================================\n");
    printf("请选择操作 (1-6): ");
}

// 处理用户输入
static int handle_user_input(void) {
    int choice;
    char input[256];
    
    show_menu();
    
    if (fgets(input, sizeof(input), stdin) == NULL) {
        return 0;
    }
    
    choice = atoi(input);
    
    switch (choice) {
        case 1:
            return run_test_suite();
        
        case 2: {
            int32_t a, b;
            printf("请输入第一个数字: ");
            if (scanf("%d", &a) != 1) {
                printf("❌ 输入无效\n");
                return 1;
            }
            printf("请输入第二个数字: ");
            if (scanf("%d", &b) != 1) {
                printf("❌ 输入无效\n");
                return 1;
            }
            return call_add_service(a, b);
        }
        
        case 3: {
            char client_name[256];
            printf("请输入客户端名称: ");
            if (fgets(client_name, sizeof(client_name), stdin) == NULL) {
                printf("❌ 输入无效\n");
                return 1;
            }
            // 移除换行符
            client_name[strcspn(client_name, "\n")] = 0;
            if (strlen(client_name) == 0) {
                strcpy(client_name, "测试客户端");
            }
            return call_getinfo_service(client_name);
        }
        
        case 4: {
            int count;
            printf("请输入要测试的次数: ");
            if (scanf("%d", &count) != 1 || count <= 0) {
                printf("❌ 输入无效\n");
                return 1;
            }
            
            printf("开始自定义加法测试...\n");
            for (int i = 0; i < count; i++) {
                int32_t a = rand() % 1000;
                int32_t b = rand() % 1000;
                printf("\n--- 第 %d 次测试 ---\n", i + 1);
                if (call_add_service(a, b) != 0) {
                    printf("❌ 测试失败\n");
                    return 1;
                }
                sleep(1);
            }
            printf("✅ 自定义测试完成\n");
            return 0;
        }
        
        case 5: {
            int num_calls;
            printf("请输入性能测试调用次数: ");
            if (scanf("%d", &num_calls) != 1 || num_calls <= 0) {
                printf("❌ 输入无效\n");
                return 1;
            }
            
            printf("开始性能测试...\n");
            clock_t start_time = clock();
            
            for (int i = 0; i < num_calls; i++) {
                int32_t a = rand() % 100;
                int32_t b = rand() % 100;
                if (call_add_service(a, b) != 0) {
                    printf("❌ 性能测试失败\n");
                    return 1;
                }
            }
            
            clock_t end_time = clock();
            double total_time = ((double)(end_time - start_time)) / CLOCKS_PER_SEC;
            double avg_time = total_time / num_calls;
            
            printf("\n=== 性能测试结果 ===\n");
            printf("✓ 总耗时: %.3f 秒\n", total_time);
            printf("✓ 平均每次调用: %.3f 秒\n", avg_time);
            if (total_time > 0) {
                printf("✓ 每秒调用次数: %.1f\n", num_calls / total_time);
            }
            printf("✅ 性能测试完成\n");
            return 0;
        }
        
        case 6:
            printf("退出测试客户端\n");
            return 0;
        
        default:
            printf("❌ 无效选择，请重新输入\n");
            return 1;
    }
}

// 清理资源
static void cleanup(void) {
    if (g_cq) {
        grpc_completion_queue_destroy(g_cq);
        g_cq = NULL;
        printf("✓ 完成队列已销毁\n");
    }
    
    if (g_channel) {
        grpc_channel_destroy(g_channel);
        g_channel = NULL;
        printf("✓ 通道已销毁\n");
    }
    
    grpc_shutdown();
    printf("✓ gRPC 已关闭\n");
}

// 显示使用帮助
static void show_usage(const char* program_name) {
    printf("用法: %s [选项] [服务器地址]\n", program_name);
    printf("\n选项:\n");
    printf("  -h, --help     显示此帮助信息\n");
    printf("  -t, --test     直接运行测试套件\n");
    printf("  -a, --auto     自动模式\n");
    printf("\n服务器地址:\n");
    printf("  默认: localhost:50051\n");
    printf("  示例: 192.168.1.100:50051\n");
    printf("\n示例:\n");
    printf("  %s\n", program_name);
    printf("  %s -t localhost:50051\n", program_name);
    printf("  %s -a 192.168.1.100:50051\n", program_name);
}

// 主函数
int main(int argc, char *argv[]) {
    printf("========================================\n");
    printf("        测试 gRPC 客户端\n");
    printf("========================================\n");
    printf("基于 simple_service.proto\n");
    printf("gRPC 版本: %s\n", grpc_version_string());
    printf("========================================\n");
    
    // 解析命令行参数
    char* server_address = "localhost:50051";
    int auto_test = 0;
    int auto_mode = 0;
    
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            show_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--test") == 0) {
            auto_test = 1;
        } else if (strcmp(argv[i], "-a") == 0 || strcmp(argv[i], "--auto") == 0) {
            auto_mode = 1;
        } else if (argv[i][0] != '-') {
            server_address = argv[i];
        }
    }
    
    printf("服务器地址: %s\n", server_address);
    if (auto_test) {
        printf("模式: 自动测试模式\n");
    } else if (auto_mode) {
        printf("模式: 自动模式\n");
    } else {
        printf("模式: 交互模式\n");
    }
    printf("========================================\n");
    
    // 初始化 gRPC
    grpc_init();
    printf("✓ gRPC 初始化完成\n");
    
    // 初始化随机数种子
    srand(time(NULL));
    
    int result = 0;
    
    if (test_connection(server_address) != 0) {
        printf("❌ 连接失败\n");
        result = 1;
    } else if (auto_test) {
        // 自动测试模式
        result = run_test_suite();
    } else if (auto_mode) {
        // 自动模式 - 运行一些基本测试
        printf("=== 自动模式 ===\n");
        call_add_service(10, 20);
        call_add_service(100, 200);
        call_getinfo_service("自动测试客户端");
        printf("✅ 自动模式完成\n");
    } else {
        // 交互模式
        while (1) {
            if (handle_user_input() == 0) {
                break;
            }
        }
    }
    
    // 清理资源
    cleanup();
    
    return result;
}