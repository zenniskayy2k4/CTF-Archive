// --- Function: .init_proc ---
__int64 (**init_proc())(void)
{
  __int64 (**result)(void); // rax

  result = &_gmon_start__;
  if ( &_gmon_start__ )
    return (__int64 (**)(void))_gmon_start__();
  return result;
}


// --- Function: sub_400980 ---
__int64 sub_400980()
{
  return qword_6158D8();
}


// --- Function: .__snprintf_chk ---
// attributes: thunk
__int64 __snprintf_chk()
{
  return _snprintf_chk();
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: ._exit ---
// attributes: thunk
void __noreturn _exit(int status)
{
  exit(status);
}


// --- Function: .qsort ---
// attributes: thunk
void qsort(void *base, size_t nmemb, size_t size, __compar_fn_t compar)
{
  qsort(base, nmemb, size, compar);
}


// --- Function: .write ---
// attributes: thunk
ssize_t write(int fd, const void *buf, size_t n)
{
  return write(fd, buf, n);
}


// --- Function: .opendir ---
// attributes: thunk
DIR *opendir(const char *name)
{
  return opendir(name);
}


// --- Function: .strlen ---
// attributes: thunk
size_t strlen(const char *s)
{
  return strlen(s);
}


// --- Function: .snprintf ---
// attributes: thunk
int snprintf(char *s, size_t maxlen, const char *format, ...)
{
  return snprintf(s, maxlen, format);
}


// --- Function: .strrchr ---
// attributes: thunk
char *strrchr(const char *s, int c)
{
  return strrchr(s, c);
}


// --- Function: .lseek ---
// attributes: thunk
__off_t lseek(int fd, __off_t offset, int whence)
{
  return lseek(fd, offset, whence);
}


// --- Function: .memset ---
// attributes: thunk
void *memset(void *s, int c, size_t n)
{
  return memset(s, c, n);
}


// --- Function: .close ---
// attributes: thunk
int close(int fd)
{
  return close(fd);
}


// --- Function: .closedir ---
// attributes: thunk
int closedir(DIR *dirp)
{
  return closedir(dirp);
}


// --- Function: .read ---
// attributes: thunk
ssize_t read(int fd, void *buf, size_t nbytes)
{
  return read(fd, buf, nbytes);
}


// --- Function: .calloc ---
// attributes: thunk
void *calloc(size_t nmemb, size_t size)
{
  return calloc(nmemb, size);
}


// --- Function: .strcmp ---
// attributes: thunk
int strcmp(const char *s1, const char *s2)
{
  return strcmp(s1, s2);
}


// --- Function: .__memcpy_chk ---
// attributes: thunk
__int64 __memcpy_chk()
{
  return _memcpy_chk();
}


// --- Function: .memcpy ---
// attributes: thunk
void *memcpy(void *dest, const void *src, size_t n)
{
  return memcpy(dest, src, n);
}


// --- Function: .__xstat ---
// attributes: thunk
int __xstat(int ver, const char *filename, struct stat *stat_buf)
{
  return _xstat(ver, filename, stat_buf);
}


// --- Function: .readdir ---
// attributes: thunk
struct dirent *readdir(DIR *dirp)
{
  return readdir(dirp);
}


// --- Function: .malloc ---
// attributes: thunk
void *malloc(size_t size)
{
  return malloc(size);
}


// --- Function: .__fxstat ---
// attributes: thunk
int __fxstat(int ver, int fildes, struct stat *stat_buf)
{
  return _fxstat(ver, fildes, stat_buf);
}


// --- Function: .realloc ---
// attributes: thunk
void *realloc(void *ptr, size_t size)
{
  return realloc(ptr, size);
}


// --- Function: .open ---
// attributes: thunk
int open(const char *file, int oflag, ...)
{
  return open(file, oflag);
}


// --- Function: main ---
void __fastcall __noreturn main(int a1, char **a2, char **a3)
{
  void (__fastcall **v3)(void *); // rax

  dword_619B80 = a1;
  qword_619B88 = (__int64)a2;
  while ( 1 )
  {
    v3 = (void (__fastcall **)(void *))malloc(0x20uLL);
    v3[2](v3);
  }
}


// --- Function: sub_400B40 ---
__int64 (__fastcall *sub_400B40())()
{
  __int64 (__fastcall *result)(); // rax

  qword_619B90 = _malloc_hook;
  _malloc_hook = (__int64)sub_400C70;
  result = sub_400CD0;
  _free_hook = (__int64)sub_400CD0;
  return result;
}


// --- Function: sub_400B70 ---
void sub_400B70()
{
  free(&unk_616C10);
}


// --- Function: start ---
// positive sp value has been detected, the output may be wrong!
void __fastcall __noreturn start(__int64 a1, __int64 a2, void (*a3)(void))
{
  __int64 v3; // rax
  int v4; // esi
  __int64 v5; // [rsp-8h] [rbp-8h] BYREF
  char *retaddr; // [rsp+0h] [rbp+0h] BYREF

  v4 = v5;
  v5 = v3;
  _libc_start_main((int (__fastcall *)(int, char **, char **))main, v4, &retaddr, init, fini, a3, &v5);
  __halt();
}


// --- Function: nullsub_1 ---
void nullsub_1()
{
  ;
}


// --- Function: sub_400BC0 ---
void *sub_400BC0()
{
  return &unk_618790;
}


// --- Function: sub_400BF0 ---
__int64 sub_400BF0()
{
  return 0LL;
}


// --- Function: sub_400C30 ---
void *sub_400C30()
{
  void *result; // rax

  if ( !byte_6187B0 )
  {
    result = sub_400BC0();
    byte_6187B0 = 1;
  }
  return result;
}


// --- Function: sub_400C60 ---
__int64 sub_400C60()
{
  return sub_400BF0();
}


// --- Function: sub_400C70 ---
void *__fastcall sub_400C70(size_t a1)
{
  __int64 v1; // rbx
  void *result; // rax

  v1 = _malloc_hook;
  _malloc_hook = qword_619B90;
  if ( (a1 & 0xFFFFFFFFFFFFFFF0LL) == 32 && dword_6187B4 > 0 )
  {
    --dword_6187B4;
    result = malloc(a1);
    _malloc_hook = v1;
  }
  else
  {
    result = malloc(a1);
    _malloc_hook = v1;
  }
  return result;
}


// --- Function: sub_400CD0 ---
void __fastcall sub_400CD0(__int64 *a1)
{
  __int64 v1; // r12
  __int64 v2; // rax
  __int64 v3; // rbp
  unsigned __int64 v4; // rax
  int v5; // eax

  v1 = _free_hook;
  if ( !a1 )
    goto LABEL_7;
  v2 = *(a1 - 1);
  v3 = *a1;
  _free_hook = 0LL;
  v4 = v2 & 0xFFFFFFFFFFFFFFF0LL;
  if ( a1 - 2 >= (__int64 *)aOa0o && a1 - 2 < (__int64 *)&aOa0o[11520] )
  {
    if ( v4 != 48 )
      goto LABEL_5;
    v5 = 1;
  }
  else
  {
    if ( v4 != 48 )
      goto LABEL_5;
    if ( dword_6187B4 > 6 )
    {
      while ( 1 )
        ;
    }
    v5 = dword_6187B4 + 1;
  }
  dword_6187B4 = v5;
LABEL_5:
  free(a1);
  if ( v3 )
    *a1 = v3;
LABEL_7:
  _free_hook = v1;
}


// --- Function: sub_400D80 ---
unsigned __int64 __fastcall sub_400D80(__int64 a1, unsigned __int64 a2, __int64 a3, __int64 a4)
{
  char v4; // r15
  unsigned __int64 v5; // rbx
  __int64 v6; // rbp
  unsigned __int64 v7; // r14
  unsigned __int64 v8; // r9
  __int64 v9; // r10
  __int64 v10; // r8
  __int64 v11; // rdi
  __int64 v12; // rax
  unsigned __int64 v13; // rdx
  char v14; // cl
  __int64 v15; // rax
  unsigned __int64 v16; // r8
  unsigned __int64 v17; // r10
  unsigned __int64 v19; // r11
  unsigned __int64 v20; // r9
  unsigned __int64 v21; // rtt
  unsigned __int64 v22; // rdx
  char v23; // cl
  __int64 v24; // [rsp+0h] [rbp-68h]
  unsigned __int64 v25; // [rsp+8h] [rbp-60h]
  char v26; // [rsp+14h] [rbp-54h]
  __int64 v29; // [rsp+30h] [rbp-38h]

  v4 = a4;
  v5 = 1LL;
  v6 = 7LL;
  if ( a2 )
    v5 = a2;
  v29 = 17 * a4;
  v24 = *(_QWORD *)(a3 + 8) ^ a4 ^ 0x574156455F444952LL;
  v25 = a4 + 91;
  do
  {
    v26 = v6 + 1;
    v7 = v25 % v5;
    if ( a2 )
    {
      v19 = v29;
      v20 = 0LL;
      v9 = 0LL;
      v10 = 0LL;
      v11 = 0LL;
      do
      {
        v21 = v19;
        v11 += (((int)*(unsigned __int8 *)(a1 + v19 % a2) >> v6) & 1) == 0;
        v19 += 131LL;
        v22 = (v7 >= v20) & (unsigned __int64)((int)*(unsigned __int8 *)(a1 + v21 % a2) >> v6);
        v23 = v6 + v20++;
        v10 += v22;
        v9 ^= (unsigned __int64)*(unsigned __int8 *)(a1 + v21 % a2) << (v23 & 7);
      }
      while ( v5 != v20 );
    }
    else
    {
      v8 = 0LL;
      v9 = 0LL;
      v10 = 0LL;
      v11 = 0LL;
      do
      {
        v12 = (unsigned __int8)(v8 + v4);
        v11 += (((int)(unsigned __int8)(v8 + v4) >> v6) & 1) == 0;
        v13 = (v7 >= v8) & (unsigned __int64)((int)(unsigned __int8)(v8 + v4) >> v6);
        v14 = v6 + v8++;
        v10 += v13;
        v9 ^= v12 << (v14 & 7);
      }
      while ( v5 != v8 );
    }
    v25 -= 13LL;
    v15 = *(_QWORD *)(a3 + 8 * v6--) ^ v24;
    v16 = ((v10 << 33) ^ (v11 << v26) ^ v15 ^ v9) - 0x61C8864680B583EBLL;
    v17 = 0x94D049BB133111EBLL
        * ((0xBF58476D1CE4E5B9LL * ((v16 >> 30) ^ v16)) ^ ((0xBF58476D1CE4E5B9LL * ((v16 >> 30) ^ v16)) >> 27));
    v24 = v17 ^ (v17 >> 31);
  }
  while ( v6 != -1 );
  return v17 ^ (v17 >> 31);
}


// --- Function: sub_400F60 ---
unsigned __int64 __fastcall sub_400F60(__int64 a1, __int64 a2, __int64 a3)
{
  __int64 v3; // rbp
  __int64 v4; // r14
  __int64 v5; // r13
  __int64 v6; // r8
  int v7; // ecx
  __int64 v8; // rdx
  unsigned __int64 v9; // rdx
  unsigned __int64 v10; // rax
  int v11; // ecx
  unsigned __int64 i; // rcx
  char v13; // r13
  unsigned __int64 v14; // rdx
  _BYTE *v15; // rdx
  __int64 v16; // r13
  __int64 v17; // rcx
  unsigned __int64 v18; // r8
  int v19; // er8
  __int64 v20; // rdx
  unsigned __int64 v21; // rdx
  unsigned __int64 v22; // rax
  unsigned __int64 result; // rax
  int v24; // er8
  __int64 v25; // [rsp+0h] [rbp-50h]
  __int64 v26; // [rsp+8h] [rbp-48h]
  __int64 v27; // [rsp+18h] [rbp-38h]

  if ( a2 )
  {
    v3 = 0LL;
    v27 = a3 ^ 0x7065726D5F627261LL;
    v25 = a3 ^ 0x786F725F62726164LL;
    v26 = a2 ^ a3;
    do
    {
      v4 = a1;
      v5 = 0LL;
      v6 = v3 ^ v26;
      v7 = ((0x94D049BB133111EBLL
           * ((0xBF58476D1CE4E5B9LL
             * (((v6 ^ 0x62726169645F6331LL) - 0x61C8864680B583EBLL) ^ (((v6 ^ 0x62726169645F6331uLL)
                                                                       - 0x61C8864680B583EBLL) >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (((v6 ^ 0x62726169645F6331LL) - 0x61C8864680B583EBLL) ^ (((v6 ^ 0x62726169645F6331uLL) - 0x61C8864680B583EBLL) >> 30))) >> 27))) >> 31) ^ (321982955 * ((484763065 * (((v3 ^ v26 ^ 0x645F6331) + 2135587861) ^ (((v3 ^ v26 ^ 0x62726169645F6331uLL) - 0x61C8864680B583EBLL) >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (((v3 ^ v26 ^ 0x62726169645F6331LL) - 0x61C8864680B583EBLL) ^ (((v3 ^ v26 ^ 0x62726169645F6331uLL) - 0x61C8864680B583EBLL) >> 30))) >> 27)));
      do
      {
        ++v4;
        v8 = v5 ^ v26 ^ (v3 << 37);
        v5 -= 0x61C8864680B583EBLL;
        v9 = 0xBF58476D1CE4E5B9LL
           * ((v8 - 0x61C8864680B583EBLL) ^ ((unsigned __int64)(v8 - 0x61C8864680B583EBLL) >> 30));
        v10 = (0x94D049BB133111EBLL * (v9 ^ (v9 >> 27))) ^ ((0x94D049BB133111EBLL * (v9 ^ (v9 >> 27))) >> 31);
        v11 = v10 + *(unsigned __int8 *)(v4 - 1) + v7;
        *(_BYTE *)(v4 - 1) = v11;
        v7 = (v10 >> 23) ^ v11;
      }
      while ( 0x9E3779B97F4A7C15LL * a2 != v5 );
      for ( i = 0LL; ; ++i )
      {
        v13 = *(_BYTE *)(a1 + i);
        v14 = 0xBF58476D1CE4E5B9LL
            * (((v3 ^ v27 ^ i) - 0x61C8864680B583EBLL) ^ (((v3 ^ v27 ^ i) - 0x61C8864680B583EBLL) >> 30));
        v15 = (_BYTE *)(a1
                      + i
                      + (((0x94D049BB133111EBLL * (v14 ^ (v14 >> 27))) >> 31) ^ (0x94D049BB133111EBLL
                                                                               * (v14 ^ (v14 >> 27))))
                      % (a2 - i));
        *(_BYTE *)(a1 + i) = *v15;
        *v15 = v13;
        if ( a2 == i + 1 )
          break;
      }
      v16 = 0x2917014799A6026DLL - 0x2917014799A6026DLL * a2;
      v17 = a1 + i;
      v18 = 0x94D049BB133111EBLL
          * ((0xBF58476D1CE4E5B9LL
            * ((((v6 ^ 0x62726169645F6332uLL) - 0x61C8864680B583EBLL) >> 30) ^ ((v6 ^ 0x62726169645F6332LL)
                                                                              - 0x61C8864680B583EBLL))) ^ ((0xBF58476D1CE4E5B9LL * ((((v6 ^ 0x62726169645F6332uLL) - 0x61C8864680B583EBLL) >> 30) ^ ((v6 ^ 0x62726169645F6332LL) - 0x61C8864680B583EBLL))) >> 27));
      v19 = (v18 >> 31) ^ v18;
      do
      {
        --v17;
        v20 = v16 ^ v25 ^ (v3 << 29);
        v16 += 0x2917014799A6026DLL;
        v21 = 0xBF58476D1CE4E5B9LL
            * ((v20 - 0x61C8864680B583EBLL) ^ ((unsigned __int64)(v20 - 0x61C8864680B583EBLL) >> 30));
        v22 = (0x94D049BB133111EBLL * (v21 ^ (v21 >> 27))) ^ ((0x94D049BB133111EBLL * (v21 ^ (v21 >> 27))) >> 31);
        LODWORD(v21) = v22 ^ *(unsigned __int8 *)(v17 + 1);
        result = v22 >> 31;
        v24 = v21 ^ v19;
        *(_BYTE *)(v17 + 1) = v24;
        v19 = result + v24;
      }
      while ( v16 != 0x2917014799A6026DLL );
      ++v3;
    }
    while ( v3 != 5 );
  }
  return result;
}


// --- Function: sub_4011D0 ---
unsigned __int64 __fastcall sub_4011D0(__int64 a1, unsigned __int64 a2, __int64 a3, __int64 a4, unsigned __int64 a5)
{
  unsigned __int64 v5; // r8
  unsigned __int64 v6; // r15
  unsigned __int64 v7; // r8
  __int64 v8; // r10
  __int64 v9; // r9
  unsigned __int64 v10; // r14
  unsigned __int64 v11; // r14
  unsigned __int64 v12; // rcx
  unsigned __int64 v13; // rdx

  v5 = 0xBF58476D1CE4E5B9LL
     * ((((a2 ^ qword_618CC0 ^ a4 ^ (a3 << 32) ^ a5) - 0x61C8864680B583EBLL) >> 30) ^ ((a2 ^ qword_618CC0 ^ a4 ^ (a3 << 32) ^ a5)
                                                                                     - 0x61C8864680B583EBLL));
  v6 = ((0x94D049BB133111EBLL * (v5 ^ (v5 >> 27))) >> 31) ^ (0x94D049BB133111EBLL * (v5 ^ (v5 >> 27)));
  if ( a2 )
  {
    v7 = 0LL;
    v8 = 1LL;
    v9 = 0LL;
    do
    {
      v10 = 0xBF58476D1CE4E5B9LL
          * (((v9 ^ v6 ^ 0x736C6963655F6D78LL) - 0x61C8864680B583EBLL) ^ (((v9 ^ v6 ^ 0x736C6963655F6D78LL)
                                                                         - 0x61C8864680B583EBLL) >> 30));
      v11 = (((0x94D049BB133111EBLL * (v10 ^ (v10 >> 27))) >> 31) ^ (0x94D049BB133111EBLL * (v10 ^ (v10 >> 27)))) % a2;
      v12 = ((unsigned __int64)*(unsigned __int8 *)(a1 + (v11 + a2 - 1 - v7 % a2) % a2) << 23) ^ ((unsigned __int64)*(unsigned __int8 *)(a1 + (v11 + v8) % a2) << 11) ^ v11 ^ v6 ^ ((unsigned __int64)*(unsigned __int8 *)(a1 + v11) << (v7 & 0x1F));
      v13 = 0xBF58476D1CE4E5B9LL * ((v12 - 0x61C8864680B583EBLL) ^ ((v12 - 0x61C8864680B583EBLL) >> 30));
      ++v9;
      v8 += 13LL;
      v7 += 7LL;
      v6 = (0x94D049BB133111EBLL * (v13 ^ (v13 >> 27))) ^ ((0x94D049BB133111EBLL * (v13 ^ (v13 >> 27))) >> 31);
    }
    while ( v9 != 9 );
  }
  return v6;
}


// --- Function: j_.strcmp ---
// attributes: thunk
int j__strcmp(const char *s1, const char *s2)
{
  return strcmp(s1, s2);
}


// --- Function: sub_401360 ---
void __fastcall sub_401360(__int64 a1)
{
  unsigned __int64 v1; // rax
  unsigned __int64 v2; // rax
  void *v3; // rsi
  __int64 v4; // rax
  unsigned __int64 v5; // rdx
  unsigned __int64 v6; // rdx
  unsigned __int64 v7; // rcx
  __int64 v8; // rdx
  unsigned __int64 v9; // rdx

  if ( a1 )
  {
    v1 = a1 - 16;
    if ( a1 - 16 < (unsigned __int64)&unk_618760 && v1 >= (unsigned __int64)&unk_618760 - 11520 )
    {
      v2 = 0xAAAAAAAAAAAAAAABLL * ((__int64)(v1 - ((_QWORD)&unk_618760 - 11520)) >> 4);
      if ( v2 <= 0xEF )
      {
        v3 = (void *)*((_QWORD *)&unk_6187C0 + v2 + 174);
        if ( v3 )
        {
          v4 = __ROL8__(*(_QWORD *)(a1 + 24), 23);
          v5 = *(_QWORD *)(a1 - 16) ^ *(_QWORD *)(a1 + 16) ^ __ROL8__(*(_QWORD *)(a1 - 8), 17);
          v6 = 0xBF58476D1CE4E5B9LL * ((((v4 ^ v5) - 0x61C8864680B583EBLL) >> 30) ^ ((v4 ^ v5) - 0x61C8864680B583EBLL));
          v7 = v6 ^ (v6 >> 27);
          v8 = qword_618CF0++;
          v9 = 0xBF58476D1CE4E5B9LL
             * ((((((0x94D049BB133111EBLL * v7) >> 31) ^ (0x94D049BB133111EBLL * v7) ^ qword_618CE8 ^ (v8 << 9))
                - 0x61C8864680B583EBLL) >> 30) ^ ((((0x94D049BB133111EBLL * v7) >> 31) ^ (0x94D049BB133111EBLL * v7) ^ qword_618CE8 ^ (v8 << 9))
                                                - 0x61C8864680B583EBLL));
          qword_618CE8 = ((0x94D049BB133111EBLL * (v9 ^ (v9 >> 27))) >> 31) ^ (0x94D049BB133111EBLL * (v9 ^ (v9 >> 27)));
          free(v3);
        }
      }
    }
  }
}


// --- Function: sub_403400 ---
void __fastcall sub_403400(__int64 a1)
{
  qword_618CE0 = ((0x94D049BB133111EBLL
                 * ((0xBF58476D1CE4E5B9LL
                   * ((((qword_618CC0 ^ qword_618CE0 ^ 0x2032uLL) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_618CC0 ^ qword_618CE0 ^ 0x2032)
                                                                                                  - 0x61C8864680B583EBLL))) ^ ((0xBF58476D1CE4E5B9LL * ((((qword_618CC0 ^ qword_618CE0 ^ 0x2032uLL) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_618CC0 ^ qword_618CE0 ^ 0x2032) - 0x61C8864680B583EBLL))) >> 27))) >> 31) ^ (0x94D049BB133111EBLL * ((0xBF58476D1CE4E5B9LL * ((((qword_618CC0 ^ qword_618CE0 ^ 0x2032uLL) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_618CC0 ^ qword_618CE0 ^ 0x2032) - 0x61C8864680B583EBLL))) ^ ((0xBF58476D1CE4E5B9LL * ((((qword_618CC0 ^ qword_618CE0 ^ 0x2032uLL) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_618CC0 ^ qword_618CE0 ^ 0x2032) - 0x61C8864680B583EBLL))) >> 27)));
  sub_401360(a1);
}


// --- Function: sub_404D60 ---
void __noreturn sub_404D60()
{
  _exit(1);
}


// --- Function: sub_407800 ---
__int64 __fastcall sub_407800(__int64 a1, __int64 a2)
{
  size_t v2; // rbp
  __int64 v3; // rdi
  _QWORD *v4; // rax
  __int64 v5; // rdx
  __int64 v6; // rcx
  __int64 v7; // r8
  unsigned __int64 v8; // rbx
  __int64 result; // rax
  unsigned __int64 v10; // rsi
  __int64 v11; // rax
  __int64 v12; // rcx
  unsigned __int64 v13; // r9
  __m128i *v14; // rdx
  __m128i v15; // xmm0
  __m128i si128; // xmm1
  unsigned __int64 v17; // rdi
  unsigned __int64 v18; // rax
  unsigned __int64 v19; // rax
  unsigned __int64 v20; // rdx
  unsigned __int64 v21; // rax
  unsigned __int64 v22; // rcx
  __int64 v23; // rdi
  __int64 v24; // rbp
  unsigned __int64 v25; // rdx
  _QWORD *v26; // rax
  _QWORD *v27; // rax
  double v28[4]; // [rsp+8h] [rbp-20h] BYREF

  v2 = 8 * qword_618CB8;
  if ( 8 * qword_618CB8 )
  {
    if ( v2 <= 0x40 )
      v2 += 128LL;
    v3 = v2;
    v4 = malloc(v2);
    v8 = (unsigned __int64)v4;
    if ( v4 )
    {
      qword_619B10 = (__int64)v4;
      goto LABEL_6;
    }
LABEL_31:
    sub_404D60(v3, a2, v5, v6, v7);
  }
  v3 = 129LL;
  v27 = malloc(0x81uLL);
  v8 = (unsigned __int64)v27;
  if ( !v27 )
    goto LABEL_31;
  qword_619B10 = (__int64)v27;
  v2 = 129LL;
LABEL_6:
  v3 = v2;
  result = (__int64)malloc(v2);
  v7 = result;
  if ( !result )
    goto LABEL_31;
  v10 = qword_618CB8;
  qword_619B18 = result;
  if ( !qword_618CB8 )
    return result;
  v11 = (v8 >> 3) & 1;
  if ( (unsigned __int64)(qword_618CB8 - 1) <= 8 )
  {
    v19 = 0LL;
  }
  else
  {
    v12 = 0LL;
    if ( v11 )
    {
      *(_QWORD *)v8 = 0LL;
      v12 = (v8 >> 3) & 1;
    }
    v13 = v10 - v11;
    *(_QWORD *)&v28[0] = v12 + 1;
    v14 = (__m128i *)(v8 + 8 * v11);
    v15 = (__m128i)_mm_loadh_ps(v28);
    si128 = _mm_load_si128((const __m128i *)&xmmword_415520);
    v17 = (v10 - v11) >> 1;
    v18 = 0LL;
    do
    {
      ++v18;
      ++v14;
      v14[-1] = v15;
      v15 = _mm_add_epi64(v15, si128);
    }
    while ( v17 > v18 );
    v19 = (v13 & 0xFFFFFFFFFFFFFFFELL) + v12;
    if ( (v13 & 0xFFFFFFFFFFFFFFFELL) == v13 )
      goto LABEL_23;
  }
  *(_QWORD *)(v8 + 8 * v19) = v19;
  if ( v19 + 1 < v10 )
  {
    *(_QWORD *)(v8 + 8 * (v19 + 1)) = v19 + 1;
    if ( v10 > v19 + 2 )
    {
      *(_QWORD *)(v8 + 8 * (v19 + 2)) = v19 + 2;
      if ( v10 > v19 + 3 )
      {
        *(_QWORD *)(v8 + 8 * (v19 + 3)) = v19 + 3;
        if ( v10 > v19 + 4 )
        {
          *(_QWORD *)(v8 + 8 * (v19 + 4)) = v19 + 4;
          if ( v10 > v19 + 5 )
          {
            *(_QWORD *)(v8 + 8 * (v19 + 5)) = v19 + 5;
            if ( v10 > v19 + 6 )
            {
              *(_QWORD *)(v8 + 8 * (v19 + 6)) = v19 + 6;
              v20 = v19 + 7;
              if ( v10 > v19 + 7 )
              {
                v21 = v19 + 8;
                *(_QWORD *)(v8 + 8 * v20) = v20;
                if ( v10 > v21 )
                  *(_QWORD *)(v8 + 8 * v21) = v21;
              }
            }
          }
        }
      }
    }
  }
LABEL_23:
  v22 = 0LL;
  v23 = qword_618CC0 ^ qword_618CC8 ^ 0x4749445052504449LL;
  do
  {
    v24 = *(_QWORD *)(v8 + 8 * v22);
    v25 = 0xBF58476D1CE4E5B9LL * (((v23 ^ v22) - 0x61C8864680B583EBLL) ^ (((v23 ^ v22) - 0x61C8864680B583EBLL) >> 30));
    v26 = (_QWORD *)(v8
                   + 8
                   * ((((0x94D049BB133111EBLL * (v25 ^ (v25 >> 27))) >> 31) ^ (0x94D049BB133111EBLL * (v25 ^ (v25 >> 27))))
                    % (v10 - v22)
                    + v22));
    *(_QWORD *)(v8 + 8 * v22++) = *v26;
    *v26 = v24;
  }
  while ( v22 != v10 );
  result = 0LL;
  do
  {
    *(_QWORD *)(v7 + 8LL * *(_QWORD *)(v8 + 8 * result)) = result;
    ++result;
  }
  while ( v22 != result );
  return result;
}


// --- Function: sub_407A70 ---
__int64 __fastcall sub_407A70(__int64 a1, __int64 a2)
{
  unsigned __int64 v2; // r15
  __int64 v3; // rax
  unsigned __int64 v4; // rsi
  __int64 v5; // r9
  unsigned __int64 v6; // rdx
  unsigned __int64 v7; // rdx
  unsigned __int64 v8; // rdx
  unsigned __int64 v9; // rdi
  unsigned __int64 v10; // rdx
  __int64 v11; // rax
  unsigned __int64 v12; // rdi
  unsigned __int64 v13; // rax
  unsigned __int64 v14; // rax
  unsigned __int64 v15; // r14
  unsigned __int64 v16; // rax
  __int64 result; // rax
  __int64 v18; // rax
  unsigned __int64 v19; // rax
  __int64 v20; // rax
  unsigned __int64 v21; // rax
  __int64 v22; // rax
  unsigned __int64 v23; // rax
  __int64 v24; // rax
  unsigned __int64 v25; // rax
  __int64 v26; // rax
  unsigned __int64 v27; // rdx
  __int64 v28; // rax
  unsigned __int64 v29; // rdx
  __int64 v30; // rax
  unsigned __int64 v31; // rdx
  unsigned __int64 v32; // r15
  unsigned __int64 v33; // r8
  __int64 v34; // rax
  unsigned __int64 v35; // rdx
  __int64 v36; // rax
  unsigned __int64 v37; // rdx
  unsigned __int64 v38; // rax
  unsigned __int64 v39; // r8
  __int64 v40; // [rsp+8h] [rbp-60h]
  __int64 v41; // [rsp+10h] [rbp-58h]
  __int64 v42; // [rsp+18h] [rbp-50h]

  if ( !qword_619B10 )
    sub_407800(a1, a2);
  v2 = qword_618CB8;
  v3 = qword_618CC0;
  v42 = qword_618CC0;
  v41 = qword_618CC8;
  if ( !qword_618CB8 )
  {
    qword_619B78 = 0LL;
    v16 = 0x94D049BB133111EBLL
        * ((0xBF58476D1CE4E5B9LL
          * ((((qword_618CC8 ^ qword_618CC0 ^ 0x5245504149525632uLL) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_618CC8 ^ qword_618CC0 ^ 0x5245504149525632LL) - 0x61C8864680B583EBLL))) ^ ((0xBF58476D1CE4E5B9LL * ((((qword_618CC8 ^ qword_618CC0 ^ 0x5245504149525632uLL) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_618CC8 ^ qword_618CC0 ^ 0x5245504149525632LL) - 0x61C8864680B583EBLL))) >> 27));
    v9 = v16 ^ (v16 >> 31);
    goto LABEL_107;
  }
  if ( (unsigned __int64)qword_618CB8 <= 0xB )
  {
    qword_619B78 = 0LL;
    v4 = 0LL;
  }
  else
  {
    v4 = 0LL;
    v5 = 0LL;
    v40 = qword_618CC0 ^ qword_618CC8 ^ 0x554E4B5343415454LL;
    do
    {
      v6 = (((0x94D049BB133111EBLL
            * ((0xBF58476D1CE4E5B9LL
              * (((v5 ^ v40) - 0x61C8864680B583EBLL) ^ (((v5 ^ (unsigned __int64)v40) - 0x61C8864680B583EBLL) >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (((v5 ^ v40) - 0x61C8864680B583EBLL) ^ (((v5 ^ (unsigned __int64)v40) - 0x61C8864680B583EBLL) >> 30))) >> 27))) >> 31) ^ (0x94D049BB133111EBLL * ((0xBF58476D1CE4E5B9LL * (((v5 ^ v40) - 0x61C8864680B583EBLL) ^ (((v5 ^ (unsigned __int64)v40) - 0x61C8864680B583EBLL) >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (((v5 ^ v40) - 0x61C8864680B583EBLL) ^ (((v5 ^ (unsigned __int64)v40) - 0x61C8864680B583EBLL) >> 30))) >> 27))))
         % v2;
      if ( v4 )
      {
        switch ( v4 )
        {
          case 2uLL:
            while ( qword_619B20[0] == v6 || qword_619B28 == v6 )
LABEL_30:
              v6 = (v6 + 173) % v2;
            v4 = 3LL;
            break;
          case 3uLL:
            while ( qword_619B20[0] == v6 || qword_619B28 == v6 || qword_619B30 == v6 )
              v6 = (v6 + 173) % v2;
            v4 = 4LL;
            break;
          case 4uLL:
            while ( qword_619B20[0] == v6 || qword_619B28 == v6 || qword_619B30 == v6 || qword_619B38 == v6 )
              v6 = (v6 + 173) % v2;
            v4 = 5LL;
            break;
          case 5uLL:
            while ( qword_619B20[0] == v6
                 || qword_619B28 == v6
                 || qword_619B30 == v6
                 || qword_619B38 == v6
                 || qword_619B40 == v6 )
              v6 = (v6 + 173) % v2;
            v4 = 6LL;
            break;
          default:
            while ( 1 )
            {
              if ( v6 != qword_619B20[0] )
              {
                if ( v4 == 1 )
                {
                  v4 = 2LL;
                  goto LABEL_34;
                }
                if ( v6 != qword_619B28
                  && v6 != qword_619B30
                  && v6 != qword_619B38
                  && v6 != qword_619B40
                  && v6 != qword_619B48 )
                {
                  if ( v4 == 6 )
                  {
                    v4 = 7LL;
                    goto LABEL_34;
                  }
                  if ( v6 != qword_619B50 )
                  {
                    if ( v4 == 7 )
                    {
                      v4 = 8LL;
                      goto LABEL_34;
                    }
                    if ( v6 != qword_619B58 )
                    {
                      if ( v4 == 8 )
                      {
                        v4 = 9LL;
                        goto LABEL_34;
                      }
                      if ( v6 != qword_619B60 )
                      {
                        if ( v4 == 9 )
                        {
                          v4 = 10LL;
                          goto LABEL_34;
                        }
                        if ( v6 != qword_619B68 )
                        {
                          if ( v4 == 10 )
                          {
                            v4 = 11LL;
                            goto LABEL_34;
                          }
                          if ( v6 != qword_619B70 )
                            break;
                        }
                      }
                    }
                  }
                }
              }
              v6 = (v6 + 173) % v2;
            }
            if ( v4 != 11 )
            {
              qword_619B78 = v4;
              goto LABEL_30;
            }
            v4 = 12LL;
            break;
        }
      }
      else
      {
        v4 = 1LL;
      }
LABEL_34:
      qword_619B20[v5++] = v6;
    }
    while ( v5 != 11 );
    v3 = v42;
    qword_619B78 = v4;
  }
  v7 = ((v41 ^ v2 ^ v3 ^ 0x5245504149525632LL) - 0x61C8864680B583EBLL) ^ (((v41 ^ v2 ^ v3 ^ 0x5245504149525632LL)
                                                                         - 0x61C8864680B583EBLL) >> 30);
  v8 = 0x94D049BB133111EBLL * ((0xBF58476D1CE4E5B9LL * v7) ^ ((0xBF58476D1CE4E5B9LL * v7) >> 27));
  v9 = v8 ^ (v8 >> 31);
  v10 = 0LL;
  do
  {
    while ( 1 )
    {
      if ( !v4 )
      {
        v15 = v10 + 1;
        v11 = __ROL8__(v10 + 1, v10 & 0x1F);
        if ( v2 <= v10 + 1 )
          v11 = -1LL;
        goto LABEL_54;
      }
      if ( qword_619B20[0] == v10 )
      {
        v10 = qword_619B20[0] + 1;
        goto LABEL_55;
      }
      if ( v4 == 1 )
        goto LABEL_113;
      if ( qword_619B28 == v10 )
      {
        v10 = qword_619B28 + 1;
        goto LABEL_55;
      }
      if ( v4 == 2 )
        goto LABEL_113;
      if ( qword_619B30 == v10 )
      {
        v10 = qword_619B30 + 1;
        goto LABEL_55;
      }
      if ( v4 == 3 )
        goto LABEL_113;
      if ( qword_619B38 == v10 )
      {
        v10 = qword_619B38 + 1;
        goto LABEL_55;
      }
      if ( v4 == 4 )
      {
LABEL_113:
        v15 = v10 + 1;
        if ( v2 <= v10 + 1 )
          goto LABEL_81;
        v14 = v10 + 1;
        switch ( v4 )
        {
          case 2uLL:
            while ( qword_619B20[0] == v14 || qword_619B28 == v14 )
            {
              if ( v2 <= ++v14 )
                goto LABEL_81;
            }
            break;
          case 3uLL:
            while ( qword_619B20[0] == v14 || qword_619B28 == v14 || qword_619B30 == v14 )
            {
              if ( v2 <= ++v14 )
                goto LABEL_81;
            }
            break;
          case 4uLL:
            while ( qword_619B20[0] == v14 || qword_619B28 == v14 || qword_619B30 == v14 || qword_619B38 == v14 )
            {
              if ( v2 <= ++v14 )
                goto LABEL_81;
            }
            break;
          default:
            goto LABEL_79;
        }
        goto LABEL_53;
      }
      if ( qword_619B40 == v10 )
        goto LABEL_143;
      if ( v4 != 5 )
        break;
      v14 = v10 + 1;
      v15 = v10 + 1;
      if ( v2 <= v10 + 1 )
      {
LABEL_81:
        v11 = -1LL;
        goto LABEL_54;
      }
      while ( qword_619B20[0] == v14
           || qword_619B28 == v14
           || qword_619B30 == v14
           || qword_619B38 == v14
           || qword_619B40 == v14 )
      {
        if ( v2 <= ++v14 )
          goto LABEL_81;
      }
LABEL_53:
      v11 = __ROL8__(v14, v10 & 0x1F);
LABEL_54:
      v12 = v10 ^ v9;
      v10 = v15;
      v13 = 0xBF58476D1CE4E5B9LL * (((v12 ^ v11) - 0x61C8864680B583EBLL) ^ (((v12 ^ v11) - 0x61C8864680B583EBLL) >> 30));
      v9 = (0x94D049BB133111EBLL * (v13 ^ (v13 >> 27))) ^ ((0x94D049BB133111EBLL * (v13 ^ (v13 >> 27))) >> 31);
LABEL_55:
      if ( v2 <= v10 )
        goto LABEL_144;
    }
    if ( qword_619B48 == v10 )
    {
      v10 = qword_619B48 + 1;
      goto LABEL_55;
    }
    if ( v4 == 6 )
      goto LABEL_78;
    if ( qword_619B50 == v10 )
    {
      v10 = qword_619B50 + 1;
      goto LABEL_55;
    }
    if ( v4 == 7
      || v10 != qword_619B58
      && (v4 == 8 || v10 != qword_619B60 && (v4 == 9 || v10 != qword_619B68 && (v4 == 10 || v10 != qword_619B70))) )
    {
LABEL_78:
      v14 = v10 + 1;
      v15 = v10 + 1;
      if ( v2 <= v10 + 1 )
        goto LABEL_81;
LABEL_79:
      while ( qword_619B20[0] == v14
           || v4 != 1
           && (qword_619B28 == v14
            || qword_619B30 == v14
            || qword_619B38 == v14
            || qword_619B40 == v14
            || qword_619B48 == v14
            || v4 != 6
            && (v14 == qword_619B50
             || v4 != 7
             && (v14 == qword_619B58
              || v4 != 8 && (v14 == qword_619B60 || v4 != 9 && (v14 == qword_619B68 || v4 != 10 && v14 == qword_619B70))))) )
      {
        if ( v2 <= ++v14 )
          goto LABEL_81;
      }
      goto LABEL_53;
    }
LABEL_143:
    ++v10;
  }
  while ( v2 > v10 );
LABEL_144:
  if ( v4 )
  {
    v18 = __ROL8__(*((_QWORD *)&unk_6187C0 + 1 % v4 + 620), 17);
    v19 = 0xBF58476D1CE4E5B9LL
        * ((((qword_619B20[0] ^ v9 ^ v18) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_619B20[0] ^ v9 ^ v18)
                                                                          - 0x61C8864680B583EBLL));
    v9 = (0x94D049BB133111EBLL * (v19 ^ (v19 >> 27))) ^ ((0x94D049BB133111EBLL * (v19 ^ (v19 >> 27))) >> 31);
    if ( v4 != 1 )
    {
      v20 = __ROL8__(*((_QWORD *)&unk_6187C0 + 2 % v4 + 620), 17);
      v21 = 0xBF58476D1CE4E5B9LL
          * ((((qword_619B28 ^ v9 ^ v20) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_619B28 ^ v9 ^ v20)
                                                                         - 0x61C8864680B583EBLL));
      v9 = (0x94D049BB133111EBLL * (v21 ^ (v21 >> 27))) ^ ((0x94D049BB133111EBLL * (v21 ^ (v21 >> 27))) >> 31);
      if ( v4 != 2 )
      {
        v22 = __ROL8__(*((_QWORD *)&unk_6187C0 + 3 % v4 + 620), 17);
        v23 = 0xBF58476D1CE4E5B9LL
            * ((((qword_619B30 ^ v9 ^ v22) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_619B30 ^ v9 ^ v22)
                                                                           - 0x61C8864680B583EBLL));
        v9 = (0x94D049BB133111EBLL * (v23 ^ (v23 >> 27))) ^ ((0x94D049BB133111EBLL * (v23 ^ (v23 >> 27))) >> 31);
        if ( v4 != 3 )
        {
          v24 = __ROL8__(*((_QWORD *)&unk_6187C0 + 4 % v4 + 620), 17);
          v25 = 0xBF58476D1CE4E5B9LL
              * ((((qword_619B38 ^ v9 ^ v24) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_619B38 ^ v9 ^ v24)
                                                                             - 0x61C8864680B583EBLL));
          v9 = (0x94D049BB133111EBLL * (v25 ^ (v25 >> 27))) ^ ((0x94D049BB133111EBLL * (v25 ^ (v25 >> 27))) >> 31);
          if ( v4 != 4 )
          {
            v26 = __ROL8__(*((_QWORD *)&unk_6187C0 + 5 % v4 + 620), 17);
            v27 = 0xBF58476D1CE4E5B9LL
                * ((((qword_619B40 ^ v9 ^ v26) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_619B40 ^ v9 ^ v26)
                                                                               - 0x61C8864680B583EBLL));
            v9 = (0x94D049BB133111EBLL * (v27 ^ (v27 >> 27))) ^ ((0x94D049BB133111EBLL * (v27 ^ (v27 >> 27))) >> 31);
            if ( v4 != 5 )
            {
              v28 = __ROL8__(*((_QWORD *)&unk_6187C0 + 6 % v4 + 620), 17);
              v29 = 0xBF58476D1CE4E5B9LL
                  * ((((qword_619B48 ^ v9 ^ v28) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_619B48 ^ v9 ^ v28)
                                                                                 - 0x61C8864680B583EBLL));
              v9 = (0x94D049BB133111EBLL * (v29 ^ (v29 >> 27))) ^ ((0x94D049BB133111EBLL * (v29 ^ (v29 >> 27))) >> 31);
              if ( v4 != 6 )
              {
                v30 = __ROL8__(*((_QWORD *)&unk_6187C0 + 7 % v4 + 620), 17);
                v31 = 0xBF58476D1CE4E5B9LL
                    * ((((qword_619B50 ^ v9 ^ v30) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_619B50 ^ v9 ^ v30)
                                                                                   - 0x61C8864680B583EBLL));
                v9 = (0x94D049BB133111EBLL * (v31 ^ (v31 >> 27))) ^ ((0x94D049BB133111EBLL * (v31 ^ (v31 >> 27))) >> 31);
                if ( v4 != 7 )
                {
                  v32 = (qword_619B58 ^ v9 ^ __ROL8__(*((_QWORD *)&unk_6187C0 + 8 % v4 + 620), 17))
                      - 0x61C8864680B583EBLL;
                  v33 = 0x94D049BB133111EBLL
                      * ((0xBF58476D1CE4E5B9LL * ((v32 >> 30) ^ v32)) ^ ((0xBF58476D1CE4E5B9LL * ((v32 >> 30) ^ v32)) >> 27));
                  v9 = v33 ^ (v33 >> 31);
                  if ( v4 != 8 )
                  {
                    v34 = __ROL8__(*((_QWORD *)&unk_6187C0 + 9 % v4 + 620), 17);
                    v35 = 0xBF58476D1CE4E5B9LL
                        * ((((qword_619B60 ^ v9 ^ v34) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_619B60 ^ v9 ^ v34)
                                                                                       - 0x61C8864680B583EBLL));
                    v9 = (0x94D049BB133111EBLL * (v35 ^ (v35 >> 27))) ^ ((0x94D049BB133111EBLL * (v35 ^ (v35 >> 27))) >> 31);
                    if ( v4 != 9 )
                    {
                      v36 = __ROL8__(*((_QWORD *)&unk_6187C0 + 0xA % v4 + 620), 17);
                      v37 = 0xBF58476D1CE4E5B9LL
                          * ((((qword_619B68 ^ v9 ^ v36) - 0x61C8864680B583EBLL) >> 30) ^ ((qword_619B68 ^ v9 ^ v36)
                                                                                         - 0x61C8864680B583EBLL));
                      v9 = (0x94D049BB133111EBLL * (v37 ^ (v37 >> 27))) ^ ((0x94D049BB133111EBLL * (v37 ^ (v37 >> 27))) >> 31);
                      if ( v4 != 10 )
                      {
                        v38 = (qword_619B70 ^ v9 ^ __ROL8__(*((_QWORD *)&unk_6187C0 + 0xB % v4 + 620), 17))
                            - 0x61C8864680B583EBLL;
                        v39 = 0x94D049BB133111EBLL
                            * ((0xBF58476D1CE4E5B9LL * ((v38 >> 30) ^ v38)) ^ ((0xBF58476D1CE4E5B9LL
                                                                              * ((v38 >> 30) ^ v38)) >> 27));
                        v9 = v39 ^ (v39 >> 31);
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
LABEL_107:
  result = 1LL;
  if ( !v9 )
    v9 = 1LL;
  qword_618CD8 = v9;
  return result;
}


// --- Function: sub_40A130 ---
char *__fastcall sub_40A130(void *src, size_t n, size_t *a3)
{
  size_t v5; // rsi
  __int64 v6; // rdx
  unsigned int v7; // eax
  __int64 v8; // rcx
  size_t v9; // rbx
  size_t v10; // rdi
  size_t v11; // r14
  unsigned __int8 *v12; // rax
  __int64 v13; // rdx
  __int64 v14; // rcx
  char *v15; // r8
  unsigned __int8 *v16; // rbp
  char *v17; // rax
  char *v18; // r15
  unsigned __int8 *v19; // r14
  unsigned __int8 *v20; // r10
  __int64 v21; // rbx
  __int64 v22; // r13
  __int64 i; // r8
  unsigned __int64 v24; // rsi
  unsigned __int8 *v25; // rcx
  char v26; // r9
  __int64 v27; // rdi
  __int64 v28; // rax
  size_t v29; // r12
  unsigned __int64 v30; // rdx
  unsigned __int64 v31; // rdi
  unsigned __int64 v32; // rax
  size_t v33; // r12
  unsigned __int64 v34; // rsi
  size_t v35; // rcx
  unsigned __int64 v36; // rdi
  unsigned __int64 v37; // rax
  bool v38; // dl
  char *v39; // r11
  char *v40; // r13
  unsigned __int64 v41; // rax
  char *v43; // rax
  unsigned __int64 v44; // r11
  char *v45; // r13
  char *v46; // [rsp+8h] [rbp-350h]
  unsigned __int64 v48; // [rsp+18h] [rbp-340h]
  char v49[256]; // [rsp+20h] [rbp-338h] BYREF
  __m128i v50[35]; // [rsp+120h] [rbp-238h] BYREF

  v5 = (size_t)v50;
  memset(v50, 0, 0x200uLL);
  v50[0].m128i_i8[0] = 1;
  v6 = 1LL;
  memset(v49, 0, sizeof(v49));
  v7 = 2;
  do
  {
    v8 = v7;
    v50[0].m128i_i8[v6] = v7;
    v7 *= 2;
    v49[v8] = v6;
    if ( (v7 & 0x100) != 0 )
      v7 ^= 0x11Du;
    ++v6;
  }
  while ( v6 != 255 );
  *(__m128i *)((char *)&v50[15] + 15) = _mm_load_si128(v50);
  *(__m128i *)((char *)&v50[16] + 15) = _mm_load_si128(&v50[1]);
  *(__m128i *)((char *)&v50[17] + 15) = _mm_load_si128(&v50[2]);
  *(__m128i *)((char *)&v50[18] + 15) = _mm_load_si128(&v50[3]);
  *(__m128i *)((char *)&v50[19] + 15) = _mm_load_si128(&v50[4]);
  *(__m128i *)((char *)&v50[20] + 15) = _mm_load_si128(&v50[5]);
  *(__m128i *)((char *)&v50[21] + 15) = _mm_load_si128(&v50[6]);
  *(__m128i *)((char *)&v50[22] + 15) = _mm_load_si128(&v50[7]);
  *(__m128i *)((char *)&v50[23] + 15) = _mm_load_si128(&v50[8]);
  *(__m128i *)((char *)&v50[24] + 15) = _mm_load_si128(&v50[9]);
  *(__m128i *)((char *)&v50[25] + 15) = _mm_load_si128(&v50[10]);
  *(__m128i *)((char *)&v50[26] + 15) = _mm_load_si128(&v50[11]);
  *(__m128i *)((char *)&v50[27] + 15) = _mm_load_si128(&v50[12]);
  *(__m128i *)((char *)&v50[28] + 15) = _mm_load_si128(&v50[13]);
  *(__m128i *)((char *)&v50[29] + 15) = _mm_load_si128(&v50[14]);
  *(__m128i *)((char *)&v50[30] + 15) = _mm_load_si128(&v50[15]);
  v50[31].m128i_i8[15] = v50[16].m128i_i8[0];
  v9 = ((n / 0x11 - n + 16 * (n / 0x11) + 17) % 0x11 + n) / 0x11;
  if ( v9 )
  {
    v10 = 17 * v9;
    v11 = 17 * v9;
    if ( 17 * v9 <= 0x40 )
      v10 += 128LL;
  }
  else
  {
    v10 = 145LL;
    v11 = 17LL;
    v9 = 1LL;
  }
  v12 = (unsigned __int8 *)malloc(v10);
  v16 = v12;
  if ( !v12 )
    goto LABEL_28;
  v5 = 255LL;
  memset(v12, 255, v11);
  if ( n )
  {
    v5 = (size_t)src;
    memcpy(v16, src, n);
  }
  v10 = 6 * v9 + 128;
  if ( 6 * v9 >= 0x41 )
    v10 = 6 * v9;
  v17 = (char *)malloc(v10);
  v46 = v17;
  if ( !v17 )
    goto LABEL_28;
  v18 = v17;
  v19 = v16;
  memset(v17, 0, 6 * v9);
  v20 = v16 + 17;
  v48 = v9;
  v21 = (__int64)&v16[17 * v9 + 17];
  do
  {
    v22 = 3LL;
    for ( i = 8LL; i != 14; ++i )
    {
      v24 = v22;
      v25 = v19;
      v26 = 0;
      do
      {
        v27 = *v25;
        v28 = v50[0].m128i_u8[v24 % 0xFF];
        if ( (_BYTE)v28 && (_BYTE)v27 )
          v26 ^= v50[0].m128i_u8[(unsigned __int8)v49[v27] + (unsigned __int8)v49[v28]];
        ++v25;
        v24 += i;
      }
      while ( v20 != v25 );
      v18[i - 8] = v26;
      v22 += 32LL;
    }
    v20 += 17;
    v18 += 6;
    v19 += 17;
  }
  while ( (unsigned __int8 *)v21 != v20 );
  v29 = qword_618CC0 ^ n;
  v30 = 0x94D049BB133111EBLL
      * (((0xBF58476D1CE4E5B9LL
         * (((v29 ^ 0x666F675F636F6C73LL) - 0x61C8864680B583EBLL) ^ (((v29 ^ 0x666F675F636F6C73LL) - 0x61C8864680B583EBLL) >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * (((v29 ^ 0x666F675F636F6C73LL) - 0x61C8864680B583EBLL) ^ (((v29 ^ 0x666F675F636F6C73LL) - 0x61C8864680B583EBLL) >> 30))));
  v31 = 0x94D049BB133111EBLL
      * (((0xBF58476D1CE4E5B9LL
         * ((((v29 ^ 0x666F675F7461696CLL) - 0x61C8864680B583EBLL) >> 30) ^ ((v29 ^ 0x666F675F7461696CLL)
                                                                           - 0x61C8864680B583EBLL))) >> 27) ^ (0xBF58476D1CE4E5B9LL * ((((v29 ^ 0x666F675F7461696CLL) - 0x61C8864680B583EBLL) >> 30) ^ ((v29 ^ 0x666F675F7461696CLL) - 0x61C8864680B583EBLL))));
  v32 = v48 * ((v30 ^ (v30 >> 31)) % 3 + 2) + (v31 ^ (v31 >> 31)) % v48;
  if ( 23 * v48 <= v32 )
    v32 = v48;
  v5 = 23 * v48 - v32;
  v33 = v5;
  if ( !v5 )
  {
    v10 = 129LL;
LABEL_30:
    v15 = (char *)malloc(v10);
    if ( v15 )
    {
      if ( !v5 )
        goto LABEL_40;
      goto LABEL_32;
    }
LABEL_28:
    sub_404D60(v10, v5, v13, v14, v15);
  }
  v10 = v5 + 128;
  if ( v5 <= 0x40 )
    goto LABEL_30;
  v10 = 23 * v48 - v32;
  v15 = (char *)malloc(v5);
  if ( !v15 )
    goto LABEL_28;
LABEL_32:
  v34 = 0LL;
  v35 = 0LL;
  v36 = 0LL;
  do
  {
    v37 = v34 % 0x17;
    v38 = v33 > v35;
    if ( v33 > v35 )
    {
      if ( v37 <= 0x10 )
      {
        v43 = (char *)&v16[v37];
        v44 = 0LL;
        v45 = &v15[v35];
        do
        {
          ++v35;
          v45[v44++] = *v43;
          v38 = v33 > v35;
          v43 += 17;
        }
        while ( v44 < v48 && v33 > v35 );
      }
      else
      {
        v39 = &v46[v37 - 17];
        v40 = &v15[v35];
        v41 = 0LL;
        do
        {
          ++v35;
          v40[v41++] = *v39;
          v38 = v33 > v35;
          v39 += 6;
        }
        while ( v48 > v41 && v33 > v35 );
      }
    }
    ++v36;
    v34 += 7LL;
  }
  while ( v36 <= 0x16 && v38 );
LABEL_40:
  *a3 = v33;
  return v15;
}


// --- Function: sub_40D010 ---
unsigned __int64 __fastcall sub_40D010(
        void **a1,
        size_t a2,
        size_t *a3,
        unsigned __int64 *a4,
        __int64 a5,
        const char *a6,
        _BYTE *a7,
        __int64 a8)
{
  void *v9; // rdi
  size_t v11; // rax
  __int64 v12; // r8
  size_t v13; // rcx
  size_t *v14; // rdx
  size_t *v15; // r10
  __int64 v16; // r15
  unsigned __int64 v17; // r13
  __int64 v18; // rsi
  __int64 v19; // rcx
  __int64 v20; // rbx
  unsigned __int64 v21; // rcx
  unsigned __int64 v22; // rbx
  __int64 v23; // rcx
  unsigned __int64 v24; // rcx
  unsigned __int64 v25; // rbx
  unsigned __int64 v26; // rbx
  size_t v27; // rcx
  size_t v28; // rsi
  void *v29; // rax
  unsigned __int64 v30; // r8
  int v31; // er13
  __int16 v32; // r13
  size_t v33; // rcx
  size_t v34; // rsi
  void *v35; // rax
  int v36; // er14
  size_t *v37; // rbp
  unsigned __int64 v38; // r13
  void **v39; // rbx
  size_t *v40; // r12
  unsigned __int64 v41; // r13
  unsigned __int64 v42; // r13
  void *v43; // rax
  size_t v44; // r8
  size_t v45; // rsi
  unsigned __int64 v46; // r15
  size_t *v47; // rdx
  size_t *v48; // r10
  void **v49; // r12
  const char *v50; // rcx
  size_t *v51; // rbp
  __int64 v52; // rbx
  void **v53; // r14
  const char *v54; // r12
  __int64 v55; // r15
  void *v56; // rax
  char v57; // r9
  size_t v58; // rdi
  unsigned __int64 v59; // rsi
  unsigned __int64 v60; // rax
  int v61; // er9
  size_t v62; // rsi
  void **v63; // r12
  size_t *v64; // r10
  unsigned __int64 v65; // rsi
  unsigned __int64 v66; // rax
  size_t *v67; // rbx
  __int64 v68; // r14
  _BYTE *v69; // rbp
  size_t *v70; // r13
  void *v71; // rax
  char v72; // r9
  size_t v73; // rdi
  unsigned __int64 v74; // rax
  unsigned __int64 v75; // rax
  unsigned __int64 v76; // rsi
  char v77; // r9
  size_t v78; // rsi
  __int64 v79; // rcx
  unsigned __int64 v80; // rbx
  __int64 v81; // r11
  __int64 v82; // rdx
  __int64 v83; // rax
  unsigned __int64 v84; // rdx
  unsigned __int64 v85; // rax
  __int64 v86; // rdx
  unsigned __int64 v87; // rdx
  unsigned __int64 v88; // rax
  unsigned __int64 v89; // rax
  unsigned __int64 v90; // rbx
  unsigned __int64 result; // rax
  unsigned __int64 v94; // [rsp+10h] [rbp-58h]
  size_t *v96; // [rsp+18h] [rbp-50h]
  size_t *v97; // [rsp+18h] [rbp-50h]
  unsigned __int64 v98; // [rsp+18h] [rbp-50h]
  char v99; // [rsp+18h] [rbp-50h]
  size_t *v100; // [rsp+20h] [rbp-48h]
  size_t *v101; // [rsp+20h] [rbp-48h]
  size_t *v102; // [rsp+20h] [rbp-48h]
  __int64 v103; // [rsp+20h] [rbp-48h]
  size_t *v104; // [rsp+20h] [rbp-48h]
  char v105; // [rsp+20h] [rbp-48h]
  const char *v106; // [rsp+28h] [rbp-40h]
  unsigned __int64 v107; // [rsp+28h] [rbp-40h]

  v9 = (void *)a6;
  v100 = (size_t *)a2;
  v11 = strlen(a6);
  v13 = v11 - 1;
  v14 = a3;
  v15 = (size_t *)a2;
  if ( v11 - 1 > 0x5E )
    goto LABEL_65;
  v16 = 0LL;
  v17 = *a4 ^ a5;
  v18 = v11 ^ v17 ^ 0x6F61735F64697233LL;
  do
  {
    v19 = (unsigned __int8)a6[v16];
    v20 = v16++;
    v21 = v18 ^ (v19 + (v20 << 11));
    v22 = v21 >> 7;
    v23 = __ROL8__(v21, 9);
    v24 = 0xBF58476D1CE4E5B9LL * (((v23 ^ v22) - 0x61C8864680B583EBLL) ^ (((v23 ^ v22) - 0x61C8864680B583EBLL) >> 30));
    v25 = 0x94D049BB133111EBLL * (v24 ^ (v24 >> 27));
    v18 = v25 ^ (v25 >> 31);
  }
  while ( v11 != v16 );
  v26 = v25 ^ ((0x94D049BB133111EBLL * (v24 ^ (v24 >> 27))) >> 31);
  v27 = *v100;
  v28 = *a3;
  v29 = *a1;
  v30 = (0xBF58476D1CE4E5B9LL * ((v17 - 0x61C8864680B583EBLL) ^ ((v17 - 0x61C8864680B583EBLL) >> 30))) ^ ((0xBF58476D1CE4E5B9LL * ((v17 - 0x61C8864680B583EBLL) ^ ((v17 - 0x61C8864680B583EBLL) >> 30))) >> 27);
  v31 = v16 ^ ((0x94D049BB133111EBLL * v30) >> 31) ^ (321982955 * v30);
  if ( *v100 >= *a3 )
  {
    if ( v28 )
    {
      a2 = 2 * v28;
      *a3 = a2;
      if ( a2 )
      {
        if ( a2 <= 0x40 )
          a2 += 128LL;
      }
      else
      {
        a2 = 129LL;
      }
    }
    else
    {
      *a3 = 1024LL;
      a2 = 1024LL;
    }
    v9 = v29;
    v101 = a3;
    v96 = v15;
    v29 = realloc(v29, a2);
    if ( !v29 )
      goto LABEL_65;
    v15 = v96;
    v14 = v101;
    *a1 = v29;
    v27 = *v96;
  }
  *v15 = v27 + 1;
  *((_BYTE *)v29 + v27) = v31;
  v32 = BYTE1(v31);
  v33 = *v15;
  v34 = *v14;
  if ( *v15 < *v14 )
  {
    v35 = *a1;
    goto LABEL_14;
  }
  v9 = *a1;
  if ( v34 )
  {
    a2 = 2 * v34;
    *v14 = a2;
    if ( a2 )
    {
      if ( a2 < 0x41 )
        a2 += 128LL;
    }
    else
    {
      a2 = 129LL;
    }
  }
  else
  {
    *v14 = 1024LL;
    a2 = 1024LL;
  }
  v102 = v14;
  v97 = v15;
  v35 = realloc(v9, a2);
  if ( !v35 )
LABEL_65:
    sub_404D60(v9, a2, v14, v13, v12);
  v15 = v97;
  v14 = v102;
  *a1 = v35;
  v33 = *v97;
LABEL_14:
  v98 = v26;
  v106 = a6;
  v36 = 0;
  v103 = v16;
  v37 = v14;
  *v15 = v33 + 1;
  *((_BYTE *)v35 + v33) = v32;
  v38 = v26 ^ *a4 ^ a5;
  v39 = a1;
  v40 = v15;
  v41 = 0xBF58476D1CE4E5B9LL * ((v38 - 0x61C8864680B583EBLL) ^ ((v38 - 0x61C8864680B583EBLL) >> 30));
  v42 = ((0x94D049BB133111EBLL * (v41 ^ (v41 >> 27))) >> 31) ^ (0x94D049BB133111EBLL * (v41 ^ (v41 >> 27))) ^ a8;
  do
  {
    v44 = *v40;
    v45 = *v37;
    v43 = *v39;
    v46 = v42 >> v36;
    if ( *v40 >= *v37 )
    {
      if ( v45 )
      {
        a2 = 2 * v45;
        *v37 = a2;
        if ( a2 )
        {
          if ( a2 < 0x41 )
            a2 += 128LL;
        }
        else
        {
          a2 = 129LL;
        }
      }
      else
      {
        *v37 = 1024LL;
        a2 = 1024LL;
      }
      v9 = v43;
      v43 = realloc(v43, a2);
      if ( !v43 )
        goto LABEL_65;
      v44 = *v40;
      *v39 = v43;
    }
    v36 += 8;
    *v40 = v44 + 1;
    *((_BYTE *)v43 + v44) = v46;
  }
  while ( v36 != 64 );
  v47 = v37;
  v48 = v40;
  v49 = v39;
  v50 = v106;
  v107 = v98;
  v51 = v48;
  v52 = a5 ^ 0x6E616D65;
  v53 = v49;
  v54 = v50;
  v94 = 0xD6E8FEB86659FD93LL * v103;
  v55 = 0LL;
  do
  {
    v58 = *v51;
    v59 = (0x94D049BB133111EBLL
         * ((0xBF58476D1CE4E5B9LL
           * (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) ^ (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) ^ (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) >> 30))) >> 27))) ^ ((0x94D049BB133111EBLL * ((0xBF58476D1CE4E5B9LL * (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) ^ (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) ^ (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) >> 30))) >> 27))) >> 31);
    v60 = v59 >> 43;
    v61 = (v59 >> 19) ^ (321982955
                       * ((484763065
                         * (((v55 ^ v52 ^ *(_DWORD *)a4) + 2135587861) ^ (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) ^ (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) >> 30))) >> 27))) ^ ((0x94D049BB133111EBLL * ((0xBF58476D1CE4E5B9LL * (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) ^ (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) ^ (((v55 ^ v52 ^ *a4) - 0x61C8864680B583EBLL) >> 30))) >> 27))) >> 31) ^ *(unsigned __int8 *)v54;
    v62 = *v47;
    v57 = v60 ^ v61;
    v56 = *v53;
    if ( *v51 >= *v47 )
    {
      if ( v62 )
      {
        a2 = 2 * v62;
        *v47 = a2;
        if ( a2 )
        {
          if ( a2 < 0x41 )
            a2 += 128LL;
        }
        else
        {
          a2 = 129LL;
        }
      }
      else
      {
        *v47 = 1024LL;
        a2 = 1024LL;
      }
      v9 = v56;
      v104 = v47;
      v99 = v57;
      v56 = realloc(v56, a2);
      if ( !v56 )
        goto LABEL_65;
      v57 = v99;
      v58 = *v51;
      v47 = v104;
      *v53 = v56;
    }
    ++v54;
    v55 -= 0x2917014799A6026DLL;
    *v51 = v58 + 1;
    *((_BYTE *)v56 + v58) = v57;
  }
  while ( v94 != v55 );
  v63 = v53;
  v64 = v51;
  v65 = *a4;
  if ( a8 )
  {
    v66 = *a4;
    v67 = v47;
    v68 = 0LL;
    v69 = a7;
    v70 = v64;
    while ( 1 )
    {
      v73 = *v70;
      v74 = 0xBF58476D1CE4E5B9LL
          * ((((v66 ^ v68 ^ a8 ^ v107) - 0x61C8864680B583EBLL) >> 30) ^ ((v66 ^ v68 ^ a8 ^ v107) - 0x61C8864680B583EBLL));
      v75 = (0x94D049BB133111EBLL * (v74 ^ (v74 >> 27))) ^ ((0x94D049BB133111EBLL * (v74 ^ (v74 >> 27))) >> 31);
      v76 = v75 >> 43;
      v77 = (v75 >> 19) ^ v75 ^ *v69;
      v71 = *v63;
      v72 = v76 ^ v77;
      v78 = *v67;
      if ( *v70 >= *v67 )
      {
        if ( v78 )
        {
          a2 = 2 * v78;
          *v67 = a2;
          if ( a2 )
          {
            if ( a2 < 0x41 )
              a2 += 128LL;
          }
          else
          {
            a2 = 129LL;
          }
        }
        else
        {
          *v67 = 1024LL;
          a2 = 1024LL;
        }
        v9 = v71;
        v105 = v72;
        v71 = realloc(v71, a2);
        if ( !v71 )
          goto LABEL_65;
        v72 = v105;
        v73 = *v70;
        *v63 = v71;
      }
      ++v69;
      *v70 = v73 + 1;
      *((_BYTE *)v71 + v73) = v72;
      v68 -= 0x2917014799A6026DLL;
      if ( 0xD6E8FEB86659FD93LL * a8 == v68 )
        break;
      v66 = *a4;
    }
    v79 = 0LL;
    v80 = *a4 ^ a8 ^ v107;
    v81 = *a4 ^ a8 ^ 0x6F61735F64697233LL;
    do
    {
      v82 = (unsigned __int8)a7[v79];
      v83 = v79++;
      v84 = v81 ^ (v82 + (v83 << 11));
      v85 = v84 >> 7;
      v86 = __ROL8__(v84, 9);
      v87 = 0xBF58476D1CE4E5B9LL * (((v86 ^ v85) - 0x61C8864680B583EBLL) ^ (((v86 ^ v85) - 0x61C8864680B583EBLL) >> 30));
      v88 = 0x94D049BB133111EBLL * (v87 ^ (v87 >> 27));
      v81 = v88 ^ (v88 >> 31);
    }
    while ( a8 != v79 );
    v89 = v88 ^ ((0x94D049BB133111EBLL * (v87 ^ (v87 >> 27))) >> 31);
  }
  else
  {
    v80 = v65 ^ v107;
    v89 = v65 ^ 0x6F61735F64697233LL;
  }
  v90 = 0xBF58476D1CE4E5B9LL * ((((v80 ^ v89) - 0x61C8864680B583EBLL) >> 30) ^ ((v80 ^ v89) - 0x61C8864680B583EBLL));
  result = ((0x94D049BB133111EBLL * (v90 ^ (v90 >> 27))) >> 31) ^ (0x94D049BB133111EBLL * (v90 ^ (v90 >> 27)));
  *a4 = result;
  return result;
}


// --- Function: init ---
void init(void)
{
  signed __int64 v0; // rbp
  __int64 i; // rbx

  v0 = &off_6156E0 - &funcs_4153C9;
  init_proc();
  if ( v0 )
  {
    for ( i = 0LL; i != v0; ++i )
      (*(&funcs_4153C9 + i))();
  }
}


// --- Function: fini ---
void fini(void)
{
  ;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


