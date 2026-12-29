#define _GNU_SOURCE
#include <stdio.h>
#include <dlfcn.h>

// Hook vào hàm curl_easy_setopt của libcurl
typedef int (*orig_setopt_t)(void *curl, int option, ...);

int curl_easy_setopt(void *curl, int option, ...) {
    orig_setopt_t orig = (orig_setopt_t)dlsym(RTLD_NEXT, "curl_easy_setopt");
    
    __builtin_va_list args;
    __builtin_va_start(args, option);
    void *param = __builtin_va_arg(args, void *);
    __builtin_va_end(args);

    // Bắt tham số CURLOPT_POSTFIELDS (Code của nó trong libcurl là 10015)
    if (option == 10015) {
        printf("\n========================================\n");
        printf("[+] ĐÃ BẮT ĐƯỢC JSON PAYLOAD GỬI ĐI:\n%s\n", (char *)param);
        printf("========================================\n\n");
    }
    
    return orig(curl, option, param);
}