// --- Function: .init_proc ---
__int64 (**init_proc())(void)
{
  __int64 (**result)(void); // rax

  result = &_gmon_start__;
  if ( &_gmon_start__ )
    return (__int64 (**)(void))_gmon_start__();
  return result;
}


// --- Function: sub_1020 ---
void sub_1020()
{
  JUMPOUT(0LL);
}


// --- Function: .printf ---
// attributes: thunk
int printf(const char *format, ...)
{
  return printf(format);
}


// --- Function: .BIO_set_flags ---
// attributes: thunk
__int64 BIO_set_flags()
{
  return BIO_set_flags();
}


// --- Function: .sprintf ---
// attributes: thunk
int sprintf(char *s, const char *format, ...)
{
  return sprintf(s, format);
}


// --- Function: .BIO_new_mem_buf ---
// attributes: thunk
__int64 BIO_new_mem_buf()
{
  return BIO_new_mem_buf();
}


// --- Function: .EVP_DecryptInit_ex ---
// attributes: thunk
__int64 EVP_DecryptInit_ex()
{
  return EVP_DecryptInit_ex();
}


// --- Function: .EVP_DecryptFinal_ex ---
// attributes: thunk
__int64 EVP_DecryptFinal_ex()
{
  return EVP_DecryptFinal_ex();
}


// --- Function: .__isoc23_sscanf ---
// attributes: thunk
__int64 __isoc23_sscanf()
{
  return _isoc23_sscanf();
}


// --- Function: .BIO_free_all ---
// attributes: thunk
__int64 BIO_free_all()
{
  return BIO_free_all();
}


// --- Function: .strlen ---
// attributes: thunk
size_t strlen(const char *s)
{
  return strlen(s);
}


// --- Function: .strncmp ---
// attributes: thunk
int strncmp(const char *s1, const char *s2, size_t n)
{
  return strncmp(s1, s2, n);
}


// --- Function: .EVP_aes_128_cbc ---
// attributes: thunk
__int64 EVP_aes_128_cbc()
{
  return EVP_aes_128_cbc();
}


// --- Function: .EVP_DecryptUpdate ---
// attributes: thunk
__int64 EVP_DecryptUpdate()
{
  return EVP_DecryptUpdate();
}


// --- Function: .EVP_CIPHER_CTX_new ---
// attributes: thunk
__int64 EVP_CIPHER_CTX_new()
{
  return EVP_CIPHER_CTX_new();
}


// --- Function: .memcpy ---
// attributes: thunk
void *memcpy(void *dest, const void *src, size_t n)
{
  return memcpy(dest, src, n);
}


// --- Function: .BIO_f_base64 ---
// attributes: thunk
__int64 BIO_f_base64()
{
  return BIO_f_base64();
}


// --- Function: .BIO_push ---
// attributes: thunk
__int64 BIO_push()
{
  return BIO_push();
}


// --- Function: .EVP_CIPHER_CTX_free ---
// attributes: thunk
__int64 EVP_CIPHER_CTX_free()
{
  return EVP_CIPHER_CTX_free();
}


// --- Function: .curl_easy_setopt ---
// attributes: thunk
__int64 curl_easy_setopt()
{
  return curl_easy_setopt();
}


// --- Function: .BIO_read ---
// attributes: thunk
__int64 BIO_read()
{
  return BIO_read();
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: .curl_easy_cleanup ---
// attributes: thunk
__int64 curl_easy_cleanup()
{
  return curl_easy_cleanup();
}


// --- Function: .curl_easy_init ---
// attributes: thunk
__int64 curl_easy_init()
{
  return curl_easy_init();
}


// --- Function: .curl_easy_perform ---
// attributes: thunk
__int64 curl_easy_perform()
{
  return curl_easy_perform();
}


// --- Function: .malloc ---
// attributes: thunk
void *malloc(size_t size)
{
  return malloc(size);
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: .__isoc23_scanf ---
// attributes: thunk
__int64 __isoc23_scanf()
{
  return _isoc23_scanf();
}


// --- Function: .realloc ---
// attributes: thunk
void *realloc(void *ptr, size_t size)
{
  return realloc(ptr, size);
}


// --- Function: .BIO_new ---
// attributes: thunk
__int64 BIO_new()
{
  return BIO_new();
}


// --- Function: __cxa_finalize ---
// attributes: thunk
int __fastcall _cxa_finalize(void *a1)
{
  return __cxa_finalize(a1);
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  int v4; // er15
  __int64 v5; // rbx
  char *v6; // r9
  int v7; // edi
  int v8; // edx
  int v9; // ecx
  int v10; // eax
  int v11; // esi
  void *v12; // rax
  int v13; // er13
  void *v14; // rsp
  void **v15; // r14
  void *v16; // rsp
  void **v17; // r13
  char *v18; // r13
  char *v19; // r15
  char *v20; // r15
  char *v21; // r13
  __int64 v22; // r15
  __int64 v23; // rax
  int v24; // edx
  int v25; // ecx
  __int64 v26; // rbx
  void *ptr[2]; // [rsp+0h] [rbp-440h] BYREF
  int v28; // [rsp+14h] [rbp-42Ch]
  void **v29; // [rsp+18h] [rbp-428h]
  void *v30; // [rsp+20h] [rbp-420h]
  char *v31; // [rsp+28h] [rbp-418h]
  int v32; // [rsp+34h] [rbp-40Ch]
  int v33; // [rsp+38h] [rbp-408h]
  int v34; // [rsp+3Ch] [rbp-404h]
  char v35[16]; // [rsp+40h] [rbp-400h] BYREF
  char v36[16]; // [rsp+50h] [rbp-3F0h] BYREF
  char v37; // [rsp+60h] [rbp-3E0h] BYREF
  char v38; // [rsp+61h] [rbp-3DFh] BYREF
  int v39; // [rsp+90h] [rbp-3B0h]
  char v40; // [rsp+94h] [rbp-3ACh]
  char v41[64]; // [rsp+D0h] [rbp-370h] BYREF
  char s[512]; // [rsp+110h] [rbp-330h] BYREF
  char s1[304]; // [rsp+310h] [rbp-130h] BYREF

  printf("1. What type of animal was your first pet? ");
  __isoc23_scanf();
  if ( v39 == 1801680228 && !v40 )
  {
    v4 = 0;
    printf("2. What your lucky number ? ");
    v31 = &v37;
    __isoc23_scanf();
    if ( v37 == 48 )
    {
      v5 = (__int64)v31;
      v6 = &v38;
      v7 = 1;
      while ( 1 )
      {
        v8 = 0;
        v9 = 0;
        v10 = 1;
        do
        {
          v11 = v10;
          ++v8;
          v10 += v9;
          v9 = v11;
        }
        while ( v7 != v8 );
        if ( v11 % 9 != *v6 - 48 )
          break;
        ++v7;
        ++v6;
        if ( v7 == 32 )
        {
          printf("3. Enter your license name: ");
          __isoc23_scanf();
          v12 = (void *)base64_decode("aHR0cDovL3YxdC5zaXRlLw==");
          ptr[0] = v12;
          *((_BYTE *)v12 + v32) = 0;
          sprintf(s, "%s%s", (const char *)v12, v41);
          v30 = (void *)http_get(s);
          v13 = arr_len;
          v14 = alloca(arr_len);
          v15 = ptr;
          xor_bytes(&arr, (unsigned int)arr_len, v41, ptr);
          v28 = v13 / 2;
          v16 = alloca(v13 / 2);
          v29 = ptr;
          if ( v13 > 0 )
          {
            v17 = ptr;
            do
            {
              __isoc23_sscanf();
              v4 += 2;
              v15 = (void **)((char *)v15 + 2);
              v17 = (void **)((char *)v17 + 1);
            }
            while ( arr_len > v4 );
          }
          v18 = (char *)v30;
          ptr[1] = v35;
          v19 = v35;
          do
          {
            __isoc23_sscanf();
            ++v19;
            v18 += 2;
          }
          while ( v36 != v19 );
          v20 = v36;
          v21 = v31 + 32;
          do
          {
            __isoc23_sscanf();
            v5 += 2LL;
            ++v20;
          }
          while ( v21 != (char *)v5 );
          EVP_CIPHER_CTX_new();
          v22 = 0LL;
          EVP_aes_128_cbc();
          EVP_DecryptInit_ex();
          EVP_DecryptUpdate();
          EVP_DecryptFinal_ex();
          v33 += v34;
          EVP_CIPHER_CTX_free();
          v23 = v33;
          LODWORD(v23) = v33;
          v24 = v33 >> 31;
          v25 = v33;
          s[v23 + 256] = 0;
          v26 = (int)(__SPAIR64__(v24, v23) / 2);
          if ( v25 > 1 )
          {
            do
            {
              __isoc23_sscanf();
              ++v22;
            }
            while ( (int)v26 > (int)v22 );
          }
          s1[v26] = 0;
          if ( !strncmp(s1, "v1t", 3uLL) )
          {
            printf("Oh hi diddy here your flag: %s\n", s1);
            free(ptr[0]);
            free(v30);
            return 0;
          }
          break;
        }
      }
    }
  }
  puts("Wrong");
  return 0;
}


// --- Function: _start ---
// positive sp value has been detected, the output may be wrong!
void __fastcall __noreturn start(__int64 a1, __int64 a2, void (*a3)(void))
{
  __int64 v3; // rax
  int v4; // esi
  __int64 v5; // [rsp-8h] [rbp-8h] BYREF
  char *retaddr; // [rsp+0h] [rbp+0h] BYREF

  v4 = v5;
  v5 = v3;
  _libc_start_main((int (__fastcall *)(int, char **, char **))main, v4, &retaddr, 0LL, 0LL, a3, &v5);
  __halt();
}


// --- Function: deregister_tm_clones ---
char *deregister_tm_clones()
{
  return &_bss_start;
}


// --- Function: register_tm_clones ---
__int64 register_tm_clones()
{
  return 0LL;
}


// --- Function: __do_global_dtors_aux ---
char *_do_global_dtors_aux()
{
  char *result; // rax

  if ( !_bss_start )
  {
    if ( &__cxa_finalize )
      _cxa_finalize(_dso_handle);
    result = deregister_tm_clones();
    _bss_start = 1;
  }
  return result;
}


// --- Function: frame_dummy ---
__int64 frame_dummy()
{
  return register_tm_clones();
}


// --- Function: write_cb ---
size_t __fastcall write_cb(void *src, __int64 a2, __int64 a3, __int64 a4)
{
  size_t v5; // rbp
  char *v6; // rax
  _BYTE *v7; // rdx
  size_t v8; // rax

  v5 = a3 * a2;
  v6 = (char *)realloc(*(void **)a4, a3 * a2 + *(_QWORD *)(a4 + 8) + 1);
  *(_QWORD *)a4 = v6;
  memcpy(&v6[*(_QWORD *)(a4 + 8)], src, v5);
  v7 = *(_BYTE **)a4;
  v8 = v5 + *(_QWORD *)(a4 + 8);
  *(_QWORD *)(a4 + 8) = v8;
  v7[v8] = 0;
  return v5;
}


// --- Function: fib ---
__int64 __fastcall fib(int a1)
{
  int v1; // edx
  int v2; // eax
  unsigned int v3; // esi
  unsigned int v4; // ecx

  if ( a1 <= 0 )
    return 0LL;
  v1 = 0;
  v2 = 1;
  v3 = 0;
  do
  {
    v4 = v2;
    ++v1;
    v2 += v3;
    v3 = v4;
  }
  while ( a1 != v1 );
  return v4;
}


// --- Function: xor_bytes ---
void __fastcall xor_bytes(__int64 a1, int a2, const char *a3, __int64 a4)
{
  int v6; // eax
  __int64 i; // rcx

  if ( a2 > 0 )
  {
    v6 = strlen(a3);
    for ( i = 0LL; i != a2; ++i )
      *(_BYTE *)(a4 + i) = a3[(int)i % v6] ^ *(_DWORD *)(a1 + 4 * i);
  }
}


// --- Function: base64_decode ---
void *__fastcall base64_decode(char *s, _DWORD *a2)
{
  size_t v2; // rax
  void *v3; // rbp

  BIO_f_base64();
  BIO_new();
  BIO_new_mem_buf();
  BIO_set_flags();
  BIO_push();
  v2 = strlen(s);
  v3 = malloc(v2);
  *a2 = BIO_read();
  BIO_free_all();
  return v3;
}


// --- Function: http_get ---
void *http_get()
{
  void *v1; // [rsp+0h] [rbp-28h]

  curl_easy_init();
  v1 = malloc(1uLL);
  curl_easy_setopt();
  curl_easy_setopt();
  curl_easy_setopt();
  curl_easy_perform();
  curl_easy_cleanup();
  return v1;
}


// --- Function: hex_to_bytes ---
__int64 __fastcall hex_to_bytes(const char *a1, __int64 a2)
{
  const char *v3; // rbx
  size_t v4; // rax
  unsigned int v5; // er13
  __int64 v6; // r12

  v3 = a1;
  v4 = strlen(a1) >> 1;
  v5 = v4;
  if ( (int)v4 > 0 )
  {
    v6 = (__int64)&a1[2 * (unsigned int)(v4 - 1) + 2];
    do
    {
      __isoc23_sscanf();
      v3 += 2;
      ++a2;
    }
    while ( v3 != (const char *)v6 );
  }
  return v5;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


