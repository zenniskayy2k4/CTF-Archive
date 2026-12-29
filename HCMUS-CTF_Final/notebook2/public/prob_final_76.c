// --- Function: .init_proc ---
__int64 (**init_proc())(void)
{
  __int64 (**result)(void); // rax

  result = &_gmon_start__;
  if ( &_gmon_start__ )
    return (__int64 (**)(void))_gmon_start__();
  return result;
}


// --- Function: sub_360 ---
void sub_360()
{
  JUMPOUT(0LL);
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: .recv ---
// attributes: thunk
ssize_t recv(int fd, void *buf, size_t n, int flags)
{
  return recv(fd, buf, n, flags);
}


// --- Function: .__errno_location ---
// attributes: thunk
int *__errno_location(void)
{
  return _errno_location();
}


// --- Function: .setsockopt ---
// attributes: thunk
int setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen)
{
  return setsockopt(fd, level, optname, optval, optlen);
}


// --- Function: .strlen ---
// attributes: thunk
size_t strlen(const char *s)
{
  return strlen(s);
}


// --- Function: .__stack_chk_fail ---
// attributes: thunk
void __noreturn __stack_chk_fail()
{
  _stack_chk_fail();
}


// --- Function: .htons ---
// attributes: thunk
uint16_t htons(uint16_t hostshort)
{
  return htons(hostshort);
}


// --- Function: .send ---
// attributes: thunk
ssize_t send(int fd, const void *buf, size_t n, int flags)
{
  return send(fd, buf, n, flags);
}


// --- Function: .printf ---
// attributes: thunk
int printf(const char *format, ...)
{
  return printf(format);
}


// --- Function: .htonl ---
// attributes: thunk
uint32_t htonl(uint32_t hostlong)
{
  return htonl(hostlong);
}


// --- Function: .close ---
// attributes: thunk
int close(int fd)
{
  return close(fd);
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


// --- Function: .fprintf ---
// attributes: thunk
int fprintf(FILE *stream, const char *format, ...)
{
  return fprintf(stream, format);
}


// --- Function: .memcpy ---
// attributes: thunk
void *memcpy(void *dest, const void *src, size_t n)
{
  return memcpy(dest, src, n);
}


// --- Function: .pthread_mutex_unlock ---
// attributes: thunk
int pthread_mutex_unlock(pthread_mutex_t *mutex)
{
  return pthread_mutex_unlock(mutex);
}


// --- Function: .malloc ---
// attributes: thunk
void *malloc(size_t size)
{
  return malloc(size);
}


// --- Function: .pthread_detach ---
// attributes: thunk
int pthread_detach(pthread_t th)
{
  return pthread_detach(th);
}


// --- Function: .listen ---
// attributes: thunk
int listen(int fd, int n)
{
  return listen(fd, n);
}


// --- Function: .setvbuf ---
// attributes: thunk
int setvbuf(FILE *stream, char *buf, int modes, size_t n)
{
  return setvbuf(stream, buf, modes, n);
}


// --- Function: .bind ---
// attributes: thunk
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
  return bind(fd, addr, len);
}


// --- Function: .pthread_create ---
// attributes: thunk
int pthread_create(pthread_t *newthread, const pthread_attr_t *attr, void *(*start_routine)(void *), void *arg)
{
  return pthread_create(newthread, attr, start_routine, arg);
}


// --- Function: .pthread_self ---
// attributes: thunk
pthread_t pthread_self(void)
{
  return pthread_self();
}


// --- Function: .perror ---
// attributes: thunk
void perror(const char *s)
{
  perror(s);
}


// --- Function: .accept ---
// attributes: thunk
int accept(int fd, struct sockaddr *addr, socklen_t *addr_len)
{
  return accept(fd, addr, addr_len);
}


// --- Function: .atoi ---
// attributes: thunk
int atoi(const char *nptr)
{
  return atoi(nptr);
}


// --- Function: .__cxa_finalize ---
// attributes: thunk
int __fastcall __cxa_finalize(void *a1)
{
  return _cxa_finalize(a1);
}


// --- Function: .pthread_mutex_lock ---
// attributes: thunk
int pthread_mutex_lock(pthread_mutex_t *mutex)
{
  return pthread_mutex_lock(mutex);
}


// --- Function: .usleep ---
// attributes: thunk
int usleep(__useconds_t useconds)
{
  return usleep(useconds);
}


// --- Function: .socket ---
// attributes: thunk
int socket(int domain, int type, int protocol)
{
  return socket(domain, type, protocol);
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
void *deregister_tm_clones()
{
  return &_TMC_END__;
}


// --- Function: register_tm_clones ---
__int64 register_tm_clones()
{
  return 0LL;
}


// --- Function: __do_global_dtors_aux ---
void *_do_global_dtors_aux()
{
  void *result; // rax

  if ( !completed_0 )
  {
    if ( &_cxa_finalize )
      __cxa_finalize(&_dso_handle);
    result = deregister_tm_clones();
    completed_0 = 1;
  }
  return result;
}


// --- Function: frame_dummy ---
__int64 frame_dummy()
{
  return register_tm_clones();
}


// --- Function: recv_all ---
__int64 __fastcall recv_all(int a1, __int64 a2, unsigned __int64 a3)
{
  unsigned __int64 i; // [rsp+20h] [rbp-10h]
  ssize_t v6; // [rsp+28h] [rbp-8h]

  for ( i = 0LL; i < a3; i += v6 )
  {
    v6 = recv(a1, (void *)(a2 + i), a3 - i, 0);
    if ( v6 <= 0 )
      return 0xFFFFFFFFLL;
  }
  return 0LL;
}


// --- Function: send_all ---
__int64 __fastcall send_all(int a1, __int64 a2, unsigned __int64 a3)
{
  unsigned __int64 i; // [rsp+20h] [rbp-10h]
  ssize_t v6; // [rsp+28h] [rbp-8h]

  for ( i = 0LL; i < a3; i += v6 )
  {
    v6 = send(a1, (const void *)(a2 + i), a3 - i, 0x4000);
    if ( v6 <= 0 )
      return 0xFFFFFFFFLL;
  }
  return 0LL;
}


// --- Function: read_event ---
__int64 __fastcall read_event(int a1, __int64 a2)
{
  size_t v3; // rax
  unsigned int v4; // [rsp+14h] [rbp-1Ch]
  int v5; // [rsp+18h] [rbp-18h] BYREF
  unsigned int v6; // [rsp+1Ch] [rbp-14h]
  int v7[2]; // [rsp+20h] [rbp-10h] BYREF
  unsigned __int64 v8; // [rsp+28h] [rbp-8h]

  v8 = __readfsqword(0x28u);
  if ( (unsigned int)recv_all(a1, (__int64)&v5, 8uLL) )
    return 0xFFFFFFFFLL;
  if ( v5 != -1091628233 )
    return 0xFFFFFFFFLL;
  v4 = v6;
  if ( v6 <= 7 || v6 > 0x900 )
    return 0xFFFFFFFFLL;
  if ( (unsigned int)recv_all(a1, (__int64)v7, 8uLL) )
    return 0xFFFFFFFFLL;
  *(_DWORD *)a2 = v7[0];
  *(_DWORD *)(a2 + 4) = v7[1];
  if ( *(_DWORD *)(a2 + 4) != v4 - 8 || *(_DWORD *)(a2 + 4) > 0x900u )
    return 0xFFFFFFFFLL;
  if ( *(_DWORD *)(a2 + 4) )
    v3 = *(unsigned int *)(a2 + 4);
  else
    v3 = 1LL;
  *(_QWORD *)(a2 + 8) = malloc(v3);
  if ( !*(_QWORD *)(a2 + 8) )
    return 0xFFFFFFFFLL;
  if ( !*(_DWORD *)(a2 + 4) || !(unsigned int)recv_all(a1, *(_QWORD *)(a2 + 8), *(unsigned int *)(a2 + 4)) )
    return 0LL;
  free(*(void **)(a2 + 8));
  *(_QWORD *)(a2 + 8) = 0LL;
  return 0xFFFFFFFFLL;
}


// --- Function: send_event ---
__int64 __fastcall send_event(int a1, int a2, __int64 a3, unsigned int a4)
{
  int v7[2]; // [rsp+28h] [rbp-18h] BYREF
  int v8[2]; // [rsp+30h] [rbp-10h] BYREF
  unsigned __int64 v9; // [rsp+38h] [rbp-8h]

  v9 = __readfsqword(0x28u);
  v7[0] = -1091628233;
  v7[1] = a4 + 8;
  v8[0] = a2;
  v8[1] = a4;
  if ( (unsigned int)send_all(a1, (__int64)v7, 8uLL) )
    return 0xFFFFFFFFLL;
  if ( (unsigned int)send_all(a1, (__int64)v8, 8uLL) )
    return 0xFFFFFFFFLL;
  if ( a4 && (unsigned int)send_all(a1, a3, a4) )
    return 0xFFFFFFFFLL;
  return 0LL;
}


// --- Function: clone_buf ---
void *__fastcall clone_buf(const void *a1, unsigned int a2)
{
  size_t v2; // rax
  void *dest; // [rsp+18h] [rbp-8h]

  if ( a2 )
    v2 = a2;
  else
    v2 = 1LL;
  dest = malloc(v2);
  if ( dest && a1 && a2 )
    memcpy(dest, a1, a2);
  return dest;
}


// --- Function: registry_find ---
char *__fastcall registry_find(const char *a1, const char *a2)
{
  char *s1; // [rsp+18h] [rbp-8h]

  for ( s1 = (char *)registry; s1; s1 = (char *)*((_QWORD *)s1 + 10) )
  {
    if ( !strcmp(s1, a1) && !strcmp(s1 + 32, a2) )
      return s1;
  }
  return 0LL;
}


// --- Function: registry_find_name ---
char *__fastcall registry_find_name(const char *a1)
{
  char *s1; // [rsp+18h] [rbp-8h]

  for ( s1 = (char *)registry; s1; s1 = (char *)*((_QWORD *)s1 + 10) )
  {
    if ( !strcmp(s1, a1) )
      return s1;
  }
  return 0LL;
}


// --- Function: do_create ---
__int64 __fastcall do_create(__int64 a1, unsigned int a2)
{
  __int64 v3; // rdx
  __int64 v4; // rdx
  __int64 v5; // rdx
  __int64 v6; // rdx
  __int64 v7; // rdx
  __int64 v8; // rdx
  __int64 v9; // rdx
  __int64 v10; // rdx
  unsigned int v11; // [rsp+10h] [rbp-60h]
  _QWORD *ptr; // [rsp+18h] [rbp-58h]
  __int64 v13; // [rsp+20h] [rbp-50h] BYREF
  __int64 v14; // [rsp+28h] [rbp-48h]
  __int64 v15; // [rsp+30h] [rbp-40h]
  __int64 v16; // [rsp+38h] [rbp-38h]
  __int64 v17; // [rsp+40h] [rbp-30h]
  __int64 v18; // [rsp+48h] [rbp-28h]
  __int64 v19; // [rsp+50h] [rbp-20h]
  __int64 v20; // [rsp+58h] [rbp-18h]
  unsigned __int64 v21; // [rsp+68h] [rbp-8h]

  v21 = __readfsqword(0x28u);
  if ( a2 <= 0x47 )
    return 0xFFFFFFFFLL;
  v11 = *(_DWORD *)(a1 + 68);
  if ( v11 > 0x800 || a2 < (unsigned __int64)v11 + 72 )
    return 0xFFFFFFFFLL;
  v3 = *(_QWORD *)(a1 + 8);
  v13 = *(_QWORD *)a1;
  v14 = v3;
  v4 = *(_QWORD *)(a1 + 24);
  v15 = *(_QWORD *)(a1 + 16);
  v16 = v4;
  v5 = *(_QWORD *)(a1 + 40);
  v17 = *(_QWORD *)(a1 + 32);
  v18 = v5;
  v6 = *(_QWORD *)(a1 + 56);
  v19 = *(_QWORD *)(a1 + 48);
  v20 = v6;
  HIBYTE(v16) = 0;
  HIBYTE(v20) = 0;
  if ( registry_find_name((const char *)&v13) )
    return 0xFFFFFFFFLL;
  ptr = calloc(1uLL, 0x58uLL);
  if ( !ptr )
    return 0xFFFFFFFFLL;
  v7 = v14;
  *ptr = v13;
  ptr[1] = v7;
  v8 = v16;
  ptr[2] = v15;
  ptr[3] = v8;
  v9 = v18;
  ptr[4] = v17;
  ptr[5] = v9;
  v10 = v20;
  ptr[6] = v19;
  ptr[7] = v10;
  *((_DWORD *)ptr + 16) = 0;
  *((_DWORD *)ptr + 17) = v11;
  ptr[9] = clone_buf((const void *)(a1 + 72), v11);
  if ( ptr[9] )
  {
    ptr[10] = registry;
    registry = (__int64)ptr;
    return 0LL;
  }
  else
  {
    free(ptr);
    return 0xFFFFFFFFLL;
  }
}


// --- Function: do_open ---
__int64 __fastcall do_open(__int64 *a1, unsigned int a2, int a3)
{
  __int64 v4; // rdx
  __int64 v5; // rdx
  __int64 v6; // rdx
  __int64 v7; // rdx
  char *v9; // [rsp+18h] [rbp-58h]
  __int64 v10[3]; // [rsp+20h] [rbp-50h] BYREF
  __int64 v11; // [rsp+38h] [rbp-38h]
  __int64 v12[3]; // [rsp+40h] [rbp-30h] BYREF
  __int64 v13; // [rsp+58h] [rbp-18h]
  unsigned __int64 v14; // [rsp+68h] [rbp-8h]

  v14 = __readfsqword(0x28u);
  if ( a2 <= 0x3F || qword_4070[3 * a3] )
    return 0xFFFFFFFFLL;
  v4 = a1[1];
  v10[0] = *a1;
  v10[1] = v4;
  v5 = a1[3];
  v10[2] = a1[2];
  v11 = v5;
  v6 = a1[5];
  v12[0] = a1[4];
  v12[1] = v6;
  v7 = a1[7];
  v12[2] = a1[6];
  v13 = v7;
  HIBYTE(v11) = 0;
  HIBYTE(v13) = 0;
  v9 = registry_find((const char *)v10, (const char *)v12);
  if ( !v9 || *((_DWORD *)v9 + 16) )
    return 0xFFFFFFFFLL;
  qword_4070[3 * a3] = v9;
  return 0LL;
}


// --- Function: do_edit ---
__int64 __fastcall do_edit(const void *a1, unsigned int a2, int a3)
{
  unsigned int v4; // eax
  size_t n_4; // [rsp+18h] [rbp-8h]

  n_4 = qword_4070[3 * a3];
  if ( !n_4 || *(_DWORD *)(n_4 + 64) )
    return 0xFFFFFFFFLL;
  v4 = *(_DWORD *)(n_4 + 68);
  if ( a2 <= v4 )
    v4 = a2;
  memcpy(*(void **)(n_4 + 72), a1, v4);
  return 0LL;
}


// --- Function: do_view ---
__int64 __fastcall do_view(int a1, void *a2, unsigned int *a3)
{
  unsigned int v4; // eax
  unsigned int n; // [rsp+24h] [rbp-Ch]
  size_t n_4; // [rsp+28h] [rbp-8h]

  n_4 = qword_4070[3 * a1];
  if ( !n_4 || *(_DWORD *)(n_4 + 64) )
    return 0xFFFFFFFFLL;
  v4 = *(_DWORD *)(n_4 + 68);
  if ( v4 > 0x800 )
    v4 = 2048;
  n = v4;
  memcpy(a2, *(const void **)(n_4 + 72), v4);
  *a3 = n;
  return 0LL;
}


// --- Function: do_close ---
__int64 __fastcall do_close(int a1)
{
  __int64 v2; // [rsp+18h] [rbp-8h]

  v2 = qword_4070[3 * a1];
  if ( !v2 )
    return 0xFFFFFFFFLL;
  free(*(void **)(v2 + 72));
  *(_DWORD *)(v2 + 64) = 1;
  qword_4070[3 * a1] = 0LL;
  return 0LL;
}


// --- Function: do_list ---
__int64 __fastcall do_list(_DWORD *a1, _DWORD *a2)
{
  int v3; // [rsp+1Ch] [rbp-14h]
  __int64 i; // [rsp+20h] [rbp-10h]

  v3 = 0;
  for ( i = registry; i; i = *(_QWORD *)(i + 80) )
    ++v3;
  *a1 = v3;
  *a2 = 4;
  return 0LL;
}


// --- Function: do_rename ---
__int64 __fastcall do_rename(const void *a1, unsigned int a2, int a3)
{
  unsigned int v4; // eax
  unsigned int n; // [rsp+14h] [rbp-Ch]
  _DWORD *n_4; // [rsp+18h] [rbp-8h]

  n_4 = (_DWORD *)qword_4070[3 * a3];
  if ( !n_4 || n_4[16] )
    return 0xFFFFFFFFLL;
  v4 = a2;
  if ( a2 > 0x1F )
    v4 = 31;
  n = v4;
  memcpy(n_4, a1, v4);
  *((_BYTE *)n_4 + n) = 0;
  return 0LL;
}


// --- Function: do_truncate ---
__int64 __fastcall do_truncate(_DWORD *a1, unsigned int a2, int a3)
{
  __int64 v4; // [rsp+20h] [rbp-10h]

  v4 = qword_4070[3 * a3];
  if ( !v4 || *(_DWORD *)(v4 + 64) || a2 <= 3 )
    return 0xFFFFFFFFLL;
  if ( *a1 < *(_DWORD *)(v4 + 68) )
    *(_DWORD *)(v4 + 68) = *a1;
  return 0LL;
}


// --- Function: do_stat ---
__int64 __fastcall do_stat(int a1, void *a2, _DWORD *a3)
{
  int v3; // eax
  int v4; // eax
  int v7; // [rsp+24h] [rbp-2Ch]
  __int64 i; // [rsp+28h] [rbp-28h]
  __int64 v9; // [rsp+30h] [rbp-20h]
  int src[3]; // [rsp+3Ch] [rbp-14h] BYREF
  unsigned __int64 v11; // [rsp+48h] [rbp-8h]

  v11 = __readfsqword(0x28u);
  v9 = qword_4070[3 * a1];
  if ( v9 )
    v3 = *(_DWORD *)(v9 + 68);
  else
    v3 = 0;
  src[0] = v3;
  if ( v9 )
    v4 = *(_DWORD *)(v9 + 64);
  else
    v4 = -1;
  src[1] = v4;
  v7 = 0;
  for ( i = registry; i; i = *(_QWORD *)(i + 80) )
    ++v7;
  src[2] = v7;
  memcpy(a2, src, 0xCuLL);
  *a3 = 12;
  return 0LL;
}


// --- Function: do_copy ---
__int64 __fastcall do_copy(__int64 *a1, unsigned int a2, int a3)
{
  __int64 v4; // rdx
  __int64 v5; // rdx
  __int64 v6; // rdx
  __int64 v7; // rdx
  __int64 v8; // [rsp+10h] [rbp-40h]
  _QWORD *ptr; // [rsp+18h] [rbp-38h]
  __int64 v10; // [rsp+20h] [rbp-30h] BYREF
  __int64 v11; // [rsp+28h] [rbp-28h]
  __int64 v12; // [rsp+30h] [rbp-20h]
  __int64 v13; // [rsp+38h] [rbp-18h]
  unsigned __int64 v14; // [rsp+48h] [rbp-8h]

  v14 = __readfsqword(0x28u);
  v8 = qword_4070[3 * a3];
  if ( !v8 || *(_DWORD *)(v8 + 64) || a2 <= 0x1F )
    return 0xFFFFFFFFLL;
  v4 = a1[1];
  v10 = *a1;
  v11 = v4;
  v5 = a1[3];
  v12 = a1[2];
  v13 = v5;
  HIBYTE(v13) = 0;
  if ( registry_find_name((const char *)&v10) )
    return 0xFFFFFFFFLL;
  ptr = calloc(1uLL, 0x58uLL);
  if ( !ptr )
    return 0xFFFFFFFFLL;
  v6 = v11;
  *ptr = v10;
  ptr[1] = v6;
  v7 = v13;
  ptr[2] = v12;
  ptr[3] = v7;
  memcpy(ptr + 4, (const void *)(v8 + 32), 0x20uLL);
  *((_DWORD *)ptr + 17) = *(_DWORD *)(v8 + 68);
  ptr[9] = clone_buf(*(const void **)(v8 + 72), *(_DWORD *)(v8 + 68));
  if ( ptr[9] )
  {
    ptr[10] = registry;
    registry = (__int64)ptr;
    return 0LL;
  }
  else
  {
    free(ptr);
    return 0xFFFFFFFFLL;
  }
}


// --- Function: handle_event ---
__int64 __fastcall handle_event(__int64 a1, unsigned int a2)
{
  unsigned int v3; // eax
  unsigned int v4; // [rsp+10h] [rbp-820h] BYREF
  unsigned int v5; // [rsp+14h] [rbp-81Ch]
  int v6; // [rsp+18h] [rbp-818h]
  int v7; // [rsp+1Ch] [rbp-814h]
  _DWORD v8[514]; // [rsp+20h] [rbp-810h] BYREF
  unsigned __int64 v9; // [rsp+828h] [rbp-8h]

  v9 = __readfsqword(0x28u);
  if ( (*(_DWORD *)a1 & 0xF000) != 0x2000 )
    return 0xFFFFFFFFLL;
  printf("[hub] op %u from conn %d\n", *(_DWORD *)a1 & 0xF, a2);
  v5 = 0;
  v6 = 0;
  v4 = 0;
  pthread_mutex_lock(&g_lock);
  v3 = *(_DWORD *)a1 & 0xF;
  if ( v3 == 10 )
  {
    if ( (unsigned int)do_copy(*(__int64 **)(a1 + 8), *(_DWORD *)(a1 + 4), a2) )
      v5 = -1;
    goto LABEL_35;
  }
  if ( v3 > 0xA )
  {
LABEL_34:
    v5 = -1;
    goto LABEL_35;
  }
  switch ( v3 )
  {
    case 9u:
      do_stat(a2, v8, &v4);
      v6 = 1;
      break;
    case 8u:
      if ( (unsigned int)do_truncate(*(_DWORD **)(a1 + 8), *(_DWORD *)(a1 + 4), a2) )
        v5 = -1;
      break;
    case 7u:
      if ( (unsigned int)do_rename(*(const void **)(a1 + 8), *(_DWORD *)(a1 + 4), a2) )
        v5 = -1;
      break;
    case 6u:
      do_list(v8, &v4);
      v6 = 1;
      break;
    case 5u:
      if ( (unsigned int)do_close(a2) )
        v5 = -1;
      break;
    case 4u:
      if ( (unsigned int)do_view(a2, v8, &v4) )
        v5 = -1;
      else
        v6 = 1;
      break;
    case 3u:
      if ( (unsigned int)do_edit(*(const void **)(a1 + 8), *(_DWORD *)(a1 + 4), a2) )
        v5 = -1;
      break;
    case 1u:
      if ( (unsigned int)do_create(*(_QWORD *)(a1 + 8), *(_DWORD *)(a1 + 4)) )
        v5 = -1;
      break;
    case 2u:
      if ( (unsigned int)do_open(*(__int64 **)(a1 + 8), *(_DWORD *)(a1 + 4), a2) )
        v5 = -1;
      break;
    default:
      goto LABEL_34;
  }
LABEL_35:
  v7 = *((_DWORD *)&conns + 6 * (int)a2);
  pthread_mutex_unlock(&g_lock);
  if ( v6 && (unsigned int)send_event(v7, 4114, (__int64)v8, v4) )
    return 0xFFFFFFFFLL;
  else
    return v5;
}


// --- Function: conn_release ---
int __fastcall conn_release(int a1)
{
  pthread_mutex_lock(&g_lock);
  qword_4070[3 * a1] = 0LL;
  *((_DWORD *)&unk_4064 + 6 * a1) = 0;
  *((_DWORD *)&conns + 6 * a1) = -1;
  return pthread_mutex_unlock(&g_lock);
}


// --- Function: handle_conn ---
void *__fastcall handle_conn(void *a1)
{
  pthread_t v1; // rax
  int fd; // [rsp+18h] [rbp-28h]
  int v4; // [rsp+1Ch] [rbp-24h]
  __int64 v5; // [rsp+20h] [rbp-20h] BYREF
  void *ptr; // [rsp+28h] [rbp-18h]
  unsigned __int64 v7; // [rsp+38h] [rbp-8h]

  v7 = __readfsqword(0x28u);
  fd = *((_DWORD *)&conns + 6 * (int)a1);
  v1 = pthread_self();
  pthread_detach(v1);
  do
  {
    v5 = 0LL;
    ptr = 0LL;
    if ( (unsigned int)read_event(fd, (__int64)&v5) )
      break;
    v4 = handle_event((__int64)&v5, (unsigned int)a1);
    free(ptr);
    ptr = 0LL;
    usleep(0x3E8u);
  }
  while ( !v4 );
  conn_release((int)a1);
  close(fd);
  return 0LL;
}


// --- Function: setup_server ---
__int64 __fastcall setup_server(uint16_t a1)
{
  int optval; // [rsp+18h] [rbp-28h] BYREF
  int fd; // [rsp+1Ch] [rbp-24h]
  struct sockaddr addr; // [rsp+20h] [rbp-20h] BYREF
  unsigned __int64 v5; // [rsp+38h] [rbp-8h]

  v5 = __readfsqword(0x28u);
  fd = socket(2, 1, 0);
  if ( fd < 0 )
    return 0xFFFFFFFFLL;
  optval = 1;
  setsockopt(fd, 1, 2, &optval, 4u);
  *(_QWORD *)&addr.sa_family = 2LL;
  *(_QWORD *)&addr.sa_data[6] = 0LL;
  *(_WORD *)addr.sa_data = htons(a1);
  *(_DWORD *)&addr.sa_data[2] = htonl(0);
  if ( !bind(fd, &addr, 0x10u) && !listen(fd, 64) )
    return (unsigned int)fd;
  close(fd);
  return 0xFFFFFFFFLL;
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  uint16_t v4; // ax
  size_t v5; // rax
  int i; // [rsp+14h] [rbp-1Ch]
  int v7; // [rsp+18h] [rbp-18h]
  int j; // [rsp+1Ch] [rbp-14h]
  int fd; // [rsp+20h] [rbp-10h]
  int v10; // [rsp+24h] [rbp-Ch]

  if ( argc > 1 )
  {
    setvbuf(stdin, 0LL, 2, 0LL);
    setvbuf(_bss_start, 0LL, 2, 0LL);
    setvbuf(stderr, 0LL, 2, 0LL);
    for ( i = 0; i <= 255; ++i )
      *((_DWORD *)&conns + 6 * i) = -1;
    v4 = atoi(argv[1]);
    fd = setup_server(v4);
    if ( fd >= 0 )
    {
      printf("notebook hub listening on %s\n", argv[1]);
      do
      {
        while ( 1 )
        {
          v10 = accept(fd, 0LL, 0LL);
          if ( v10 < 0 )
            break;
          v7 = -1;
          pthread_mutex_lock(&g_lock);
          for ( j = 0; j <= 255; ++j )
          {
            if ( !*((_DWORD *)&unk_4064 + 6 * j) )
            {
              *((_DWORD *)&conns + 6 * j) = v10;
              *((_DWORD *)&unk_4064 + 6 * j) = 1;
              qword_4070[3 * j] = 0LL;
              v7 = j;
              break;
            }
          }
          pthread_mutex_unlock(&g_lock);
          if ( v7 >= 0 )
          {
            if ( pthread_create((pthread_t *)&conns + 3 * v7 + 1, 0LL, handle_conn, (void *)v7) )
            {
              pthread_mutex_lock(&g_lock);
              *((_DWORD *)&unk_4064 + 6 * v7) = 0;
              *((_DWORD *)&conns + 6 * v7) = -1;
              pthread_mutex_unlock(&g_lock);
              close(v10);
            }
          }
          else
          {
            v5 = strlen("hub full\n");
            send(v10, "hub full\n", v5, 0x4000);
            close(v10);
          }
        }
      }
      while ( *__errno_location() == 4 );
      return 0;
    }
    else
    {
      perror("setup_server");
      return 1;
    }
  }
  else
  {
    fprintf(stderr, "usage: %s <port>\n", *argv);
    return 1;
  }
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


