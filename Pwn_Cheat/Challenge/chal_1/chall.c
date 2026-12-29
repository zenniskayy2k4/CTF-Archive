#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void win() {
    system("/bin/sh");
}

void choose(int *n[]) {
    int i;
    char c;

    fflush(stdout);

    for(i = 0; i < 256 ; i++) {
        c = getchar();
        if (c == '0') {
            break;
        } else {
            n[c] = (int *)n[c] + 1;
        }
    }
}

int main() {
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    int numbers[256] = {0};
    
    // Gọi hàm tương tự như cấu trúc ảnh gốc
    choose(&numbers); 

    return 0;
}