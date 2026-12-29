// --- Function: .init_proc ---
__int64 (**init_proc())(void)
{
  __int64 (**result)(void); // rax

  result = &_gmon_start__;
  if ( &_gmon_start__ )
    return (__int64 (**)(void))_gmon_start__();
  return result;
}


// --- Function: sub_401020 ---
__int64 sub_401020()
{
  return qword_405FF8();
}


// --- Function: .getenv ---
// attributes: thunk
char *getenv(const char *name)
{
  return getenv(name);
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


// --- Function: .strncmp ---
// attributes: thunk
int strncmp(const char *s1, const char *s2, size_t n)
{
  return strncmp(s1, s2, n);
}


// --- Function: ._exit ---
// attributes: thunk
void __noreturn _exit(int status)
{
  exit(status);
}


// --- Function: .setsockopt ---
// attributes: thunk
int setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen)
{
  return setsockopt(fd, level, optname, optval, optlen);
}


// --- Function: .write ---
// attributes: thunk
ssize_t write(int fd, const void *buf, size_t n)
{
  return write(fd, buf, n);
}


// --- Function: .shutdown ---
// attributes: thunk
int shutdown(int fd, int how)
{
  return shutdown(fd, how);
}


// --- Function: .stpcpy ---
// attributes: thunk
char *stpcpy(char *dest, const char *src)
{
  return stpcpy(dest, src);
}


// --- Function: .strlen ---
// attributes: thunk
size_t strlen(const char *s)
{
  return strlen(s);
}


// --- Function: .strchr ---
// attributes: thunk
char *strchr(const char *s, int c)
{
  return strchr(s, c);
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


// --- Function: .alarm ---
// attributes: thunk
unsigned int alarm(unsigned int seconds)
{
  return alarm(seconds);
}


// --- Function: .close ---
// attributes: thunk
int close(int fd)
{
  return close(fd);
}


// --- Function: .strcspn ---
// attributes: thunk
size_t strcspn(const char *s, const char *reject)
{
  return strcspn(s, reject);
}


// --- Function: .strndup ---
// attributes: thunk
char *strndup(const char *string, size_t n)
{
  return strndup(string, n);
}


// --- Function: .strtoull ---
// attributes: thunk
unsigned __int64 strtoull(const char *nptr, char **endptr, int base)
{
  return strtoull(nptr, endptr, base);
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


// --- Function: .signal ---
// attributes: thunk
__sighandler_t signal(int sig, __sighandler_t handler)
{
  return signal(sig, handler);
}


// --- Function: .strtol ---
// attributes: thunk
__int64 strtol(const char *nptr, char **endptr, int base)
{
  return strtol(nptr, endptr, base);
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


// --- Function: .recvfrom ---
// attributes: thunk
ssize_t recvfrom(int fd, void *buf, size_t n, int flags, struct sockaddr *addr, socklen_t *addr_len)
{
  return recvfrom(fd, buf, n, flags, addr, addr_len);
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


// --- Function: .waitpid ---
// attributes: thunk
__pid_t waitpid(__pid_t pid, int *stat_loc, int options)
{
  return waitpid(pid, stat_loc, options);
}


// --- Function: .perror ---
// attributes: thunk
void perror(const char *s)
{
  perror(s);
}


// --- Function: .strcasestr ---
// attributes: thunk
char *strcasestr(const char *haystack, const char *needle)
{
  return strcasestr(haystack, needle);
}


// --- Function: .accept ---
// attributes: thunk
int accept(int fd, struct sockaddr *addr, socklen_t *addr_len)
{
  return accept(fd, addr, addr_len);
}


// --- Function: .connect ---
// attributes: thunk
int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
  return connect(fd, addr, len);
}


// --- Function: .getaddrinfo ---
// attributes: thunk
int getaddrinfo(const char *name, const char *service, const struct addrinfo *req, struct addrinfo **pai)
{
  return getaddrinfo(name, service, req, pai);
}


// --- Function: .fork ---
// attributes: thunk
__pid_t fork(void)
{
  return fork();
}


// --- Function: .strstr ---
// attributes: thunk
char *strstr(const char *haystack, const char *needle)
{
  return strstr(haystack, needle);
}


// --- Function: .pthread_mutex_lock ---
// attributes: thunk
int pthread_mutex_lock(pthread_mutex_t *mutex)
{
  return pthread_mutex_lock(mutex);
}


// --- Function: .freeaddrinfo ---
// attributes: thunk
void freeaddrinfo(struct addrinfo *ai)
{
  freeaddrinfo(ai);
}


// --- Function: .socket ---
// attributes: thunk
int socket(int domain, int type, int protocol)
{
  return socket(domain, type, protocol);
}


// --- Function: main ---
__int64 __fastcall main(int a1, char **a2, char **a3)
{
  char *v3; // rdi
  __int16 v4; // bp
  char *v5; // rdi
  int v6; // ebx
  int v7; // eax
  int arg; // [rsp+8h] [rbp-40h] BYREF
  int optval; // [rsp+Ch] [rbp-3Ch] BYREF
  pthread_t newthread; // [rsp+10h] [rbp-38h] BYREF
  pthread_t th; // [rsp+18h] [rbp-30h] BYREF
  struct sockaddr addr; // [rsp+20h] [rbp-28h] BYREF

  signal(17, handler);
  signal(13, (__sighandler_t)1);
  v3 = "8080";
  if ( getenv("HTTP_PORT") )
    v3 = getenv("HTTP_PORT");
  v4 = strtol(v3, 0LL, 10);
  v5 = "5555";
  if ( getenv("UDP_PORT") )
    v5 = getenv("UDP_PORT");
  arg = strtol(v5, 0LL, 10);
  pthread_create(&newthread, 0LL, start_routine, &arg);
  pthread_detach(newthread);
  v6 = socket(2, 1, 0);
  optval = 1;
  setsockopt(v6, 1, 2, &optval, 4u);
  *(_DWORD *)&addr.sa_data[10] = 0;
  *(_QWORD *)&addr.sa_data[2] = 0LL;
  addr.sa_family = 2;
  *(_WORD *)addr.sa_data = __ROL2__(v4, 8);
  if ( bind(v6, &addr, 0x10u) < 0 )
  {
    perror("bind");
  }
  else
  {
    if ( listen(v6, 128) >= 0 )
    {
      while ( 1 )
      {
        do
          v7 = accept(v6, 0LL, 0LL);
        while ( v7 < 0 );
        pthread_create(&th, 0LL, sub_401900, (void *)v7);
        pthread_detach(th);
      }
    }
    perror("listen");
  }
  return 1LL;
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
  _libc_start_main((int (__fastcall *)(int, char **, char **))main, v4, &retaddr, 0LL, 0LL, a3, &v5);
  __halt();
}


// --- Function: nullsub_1 ---
void nullsub_1()
{
  ;
}


// --- Function: sub_401480 ---
char *sub_401480()
{
  return &byte_406160;
}


// --- Function: sub_4014F0 ---
char *sub_4014F0()
{
  char *result; // rax

  if ( !byte_406160 )
  {
    result = sub_401480();
    byte_406160 = 1;
  }
  return result;
}


// --- Function: sub_401520 ---
__int64 sub_401520()
{
  return 0LL;
}


// --- Function: sub_401530 ---
__int64 __fastcall sub_401530(__int64 a1, __int64 a2, unsigned __int8 a3)
{
  unsigned __int8 v5; // di
  int v6; // er11
  __int64 v8; // rsi
  unsigned int v9; // er11
  int v10; // eax
  __int64 v11; // rcx
  int v12; // edx

  v5 = a3;
  v6 = a2 ^ a3;
  v8 = 0LL;
  v9 = v6 ^ 0x9E3779B9;
  do
  {
    v11 = (a3 ^ (unsigned __int8)v8) & 3;
    v12 = v5 + *(unsigned __int8 *)(a1 + v8);
    if ( v11 == 1 )
    {
      v10 = __ROL4__(v12 ^ 0x41, (v8 & 7) + 3) + v9;
    }
    else if ( v11 == 2 )
    {
      v10 = v9 ^ __ROR4__(65793 * v12, (v8 & 7) + 1);
    }
    else if ( ((a3 ^ (unsigned __int8)v8) & 3) != 0 )
    {
      v10 = v9 + (v12 ^ (v9 >> 11));
    }
    else
    {
      v10 = v9 ^ (v12 << (8 * (v8 & 3)));
    }
    ++v8;
    v5 += 17;
    v9 = 73244475 * __ROL4__(v10, 5) + 655360001;
  }
  while ( a2 != v8 );
  return v9 ^ 0xA5C31E2D;
}


// --- Function: sub_4015F0 ---
ssize_t __fastcall sub_4015F0(int fd, unsigned int a2, const char *a3, const char *a4, const char *a5)
{
  size_t v8; // rbp
  int v9; // eax
  char s[568]; // [rsp+0h] [rbp-238h] BYREF

  v8 = strlen(a5);
  v9 = snprintf(
         s,
         0x200uLL,
         "HTTP/1.1 %d %s\r\n"
         "Content-Type: %s\r\n"
         "Content-Length: %zu\r\n"
         "Cache-Control: no-store\r\n"
         "X-Frame-Options: DENY\r\n"
         "Connection: close\r\n"
         "\r\n",
         a2,
         a3,
         a4,
         v8);
  if ( v9 > 0 )
    write(fd, s, v9);
  return write(fd, a5, v8);
}


// --- Function: sub_401680 ---
int __fastcall sub_401680(int fd, char *name, unsigned int a3, const char *a4, const void *a5, __int64 a6, size_t n)
{
  struct addrinfo *v10; // r13
  int v11; // eax
  int v12; // ebx
  char *v14; // rax
  const char *v15; // rdi
  char v16; // al
  char v17; // al
  unsigned __int64 v18; // r14
  unsigned __int64 v19; // rbp
  signed __int64 v20; // rax
  signed __int64 v21; // rdx
  struct addrinfo *pai; // [rsp+18h] [rbp-2050h] BYREF
  char s[16]; // [rsp+20h] [rbp-2048h] BYREF
  struct addrinfo req; // [rsp+30h] [rbp-2038h] BYREF

  snprintf(s, 0x10uLL, "%d", a3);
  memset(&req, 0, sizeof(req));
  pai = 0LL;
  *(_QWORD *)&req.ai_family = 0x100000002LL;
  if ( getaddrinfo(name, s, &req, &pai) )
    return sub_4015F0(fd, 0x1F6u, "Bad Gateway", "text/plain", "upstream unavailable\n");
  v10 = pai;
  if ( !pai )
  {
    freeaddrinfo(0LL);
    return sub_4015F0(fd, 0x1F6u, "Bad Gateway", "text/plain", "upstream unavailable\n");
  }
  while ( 1 )
  {
    v11 = socket(v10->ai_family, v10->ai_socktype, v10->ai_protocol);
    v12 = v11;
    if ( v11 >= 0 )
      break;
LABEL_6:
    v10 = v10->ai_next;
    if ( !v10 )
    {
      freeaddrinfo(pai);
      return sub_4015F0(fd, 0x1F6u, "Bad Gateway", "text/plain", "upstream unavailable\n");
    }
  }
  if ( connect(v11, v10->ai_addr, v10->ai_addrlen) )
  {
    close(v12);
    goto LABEL_6;
  }
  freeaddrinfo(pai);
  v14 = strcasestr(a4, "\r\nContent-Length:");
  if ( !v14 )
  {
    if ( write(v12, a5, n) >= 0 )
      goto LABEL_19;
    return close(v12);
  }
  v15 = v14 + 17;
  v16 = v14[17];
  if ( v16 == 9 || v16 == 32 )
  {
    do
    {
      do
        v17 = *++v15;
      while ( v17 == 32 );
    }
    while ( v17 == 9 );
  }
  v18 = strtoull(v15, 0LL, 10);
  if ( write(v12, a5, n) < 0 )
    return close(v12);
  v19 = n - a6;
  do
  {
    if ( v19 >= v18 )
      break;
    v20 = recv(fd, &req, 0x2000uLL, 0);
    if ( v20 <= 0 )
      break;
    v19 += v20;
  }
  while ( write(v12, &req, v20) >= 0 );
LABEL_19:
  shutdown(v12, 1);
  do
    v21 = recv(v12, &req, 0x2000uLL, 0);
  while ( v21 > 0 && write(fd, &req, v21) >= 0 );
  return close(v12);
}


// --- Function: handler ---
void handler()
{
  while ( waitpid(-1, 0LL, 1) > 0 )
    ;
}


// --- Function: sub_401900 ---
void *__fastcall sub_401900(void *a1)
{
  char *v1; // rax
  char *v2; // r15
  size_t i; // rbp
  ssize_t v4; // rax
  __int64 j; // rax
  char *v6; // rax
  char *v7; // r12
  char *v8; // r13
  char *v9; // rax
  char *v10; // rax
  char *v11; // rbx
  size_t v12; // r12
  size_t v13; // rbx
  char *v14; // r14
  char *v15; // rsi
  int v16; // er13
  int v17; // ebx
  size_t v18; // r12
  size_t v19; // rax
  int v20; // eax
  _BYTE *v21; // rdi
  char *v22; // rsi
  size_t v23; // rdx
  __int64 v24; // rax
  const char *v26; // r13
  char *v27; // rdi
  const char *v28; // rsi
  size_t v29; // r8
  __int64 v30; // rax
  unsigned int v31; // er13
  __int64 v32; // rcx
  size_t v33; // rdx
  char *v34; // rax
  unsigned __int8 *v35; // rdx
  __int64 v36; // rcx
  int v37; // esi
  char *v38; // r8
  char *v39; // rdx
  char *v40; // rax
  char *v41; // rcx
  _DWORD *v42; // r12
  char *v43; // rax
  char *v44; // rbx
  __m128i si128; // xmm0
  unsigned int v46; // eax
  size_t v47; // [rsp+0h] [rbp-7F8h]
  __int64 v48; // [rsp+0h] [rbp-7F8h]
  int fd; // [rsp+Ch] [rbp-7ECh]
  char *s; // [rsp+10h] [rbp-7E8h]
  size_t n; // [rsp+18h] [rbp-7E0h]
  char dest[16]; // [rsp+20h] [rbp-7D8h] BYREF
  char v53[80]; // [rsp+30h] [rbp-7C8h] BYREF
  __int64 v54[7]; // [rsp+80h] [rbp-778h] BYREF
  char s1[256]; // [rsp+C0h] [rbp-738h] BYREF
  _BYTE v56[252]; // [rsp+1C0h] [rbp-638h] BYREF
  char v57[256]; // [rsp+2C0h] [rbp-538h] BYREF
  char src[4]; // [rsp+3C0h] [rbp-438h] BYREF

  fd = (int)a1;
  v1 = (char *)calloc(1uLL, 0x6001uLL);
  if ( !v1 )
    goto LABEL_65;
  v2 = v1;
  for ( i = 0LL; i <= 3; i += v4 )
  {
LABEL_3:
    v4 = recv((int)a1, &v2[i], 24576 - i, 0);
    if ( v4 <= 0 )
      goto LABEL_64;
  }
  for ( j = 3LL; j != i; ++j )
  {
    if ( v2[j - 3] == 13 && v2[j - 2] == 10 && v2[j - 1] == 13 && v2[j] == 10 )
    {
      n = j + 1;
      if ( j + 1 < 0 )
        goto LABEL_64;
      s = strndup(v2, n);
      if ( !s )
        goto LABEL_64;
      v6 = strchr(s, 32);
      v7 = v6;
      if ( !v6
        || (v8 = v6 + 1, (v9 = strchr(v6 + 1, 32)) == 0LL)
        || (v10 = (char *)(v9 - v7), v11 = v7,
                                     v12 = (size_t)(v10 - 1),
                                     v13 = v11 - s,
                                     (unsigned __int64)(v10 - 2) > 0xFE)
        || v13 - 1 > 0xE )
      {
        sub_4015F0((int)a1, 0x190u, "Bad Request", "text/plain", "bad request\n");
        free(s);
        free(v2);
        close((int)a1);
        return 0LL;
      }
      v14 = ::s1;
      memcpy(dest, s, v13);
      v15 = v8;
      dest[v13] = 0;
      v16 = -1;
      v17 = 0;
      memcpy(s1, v15, v12);
      s1[v12] = 0;
      v18 = 0LL;
      pthread_mutex_lock(&mutex);
      do
      {
        if ( *((_DWORD *)v14 + 130) )
        {
          v19 = strlen(v14);
          if ( v18 < v19 )
          {
            v47 = v19;
            v20 = strncmp(s1, v14, v19);
            if ( !v20 )
              v18 = v47;
            if ( !v20 )
              v16 = v17;
          }
        }
        ++v17;
        v14 += 524;
      }
      while ( v17 != 48 );
      if ( v16 < 0 )
      {
        pthread_mutex_unlock(&mutex);
        v21 = v56;
        v22 = s1;
        v23 = strcspn(s1, "?#");
        if ( v23 > 0xFF )
          v23 = 255LL;
        if ( (unsigned int)v23 >= 8 )
        {
          v24 = 0LL;
          v32 = (unsigned int)v23 >> 3;
          qmemcpy(v56, s1, 8 * v32);
          v22 = &s1[8 * v32];
          v21 = &v56[8 * v32];
          if ( (v23 & 4) == 0 )
          {
LABEL_30:
            if ( (v23 & 2) == 0 )
              goto LABEL_31;
            goto LABEL_78;
          }
        }
        else
        {
          v24 = 0LL;
          if ( (v23 & 4) == 0 )
            goto LABEL_30;
        }
        *(_DWORD *)v21 = *(_DWORD *)v22;
        v24 = 4LL;
        if ( (v23 & 2) == 0 )
        {
LABEL_31:
          if ( (v23 & 1) == 0 )
            goto LABEL_32;
          goto LABEL_77;
        }
LABEL_78:
        *(_WORD *)&v21[v24] = *(_WORD *)&v22[v24];
        v24 += 2LL;
        if ( (v23 & 1) == 0 )
        {
LABEL_32:
          v56[v23] = 0;
          if ( *(_WORD *)v56 != 47 && (*(_QWORD *)v56 != 0x682E7865646E692FLL || *(_DWORD *)&v56[8] != 7105908) )
          {
            if ( *(_QWORD *)v56 != 0x7A68746C6165682FLL || (v38 = "ok\n", v56[8]) )
            {
              if ( *(_QWORD *)v56 == 0x7375746174732FLL
                || *(_QWORD *)v56 == 0x6174732F6970612FLL && *(_DWORD *)&v56[8] == 7566708 )
              {
                v33 = strlen(s);
                if ( v33 )
                {
                  v34 = s;
                  v35 = (unsigned __int8 *)&s[v33];
                  LODWORD(v36) = -2128831035;
                  do
                  {
                    v37 = (unsigned __int8)*v34++;
                    v36 = 16777619 * (v37 ^ (unsigned int)v36);
                  }
                  while ( v34 != (char *)v35 );
                }
                else
                {
                  v36 = 2166136261LL;
                }
                snprintf(
                  src,
                  0x100uLL,
                  "{\"status\":\"ok\",\"node\":\"edge-%08x\",\"policy\":\"sealed\",\"console\":\"readonly\"}\n",
                  v36);
                sub_4015F0(fd, 0xC8u, "OK", "application/json", src);
                goto LABEL_76;
              }
              if ( *(_QWORD *)v56 == 0x736574756F722FLL
                || *(_QWORD *)v56 == 0x756F722F6970612FLL && *(_DWORD *)&v56[8] == 7562612
                || *(_QWORD *)v56 == 0x722F67756265642FLL && *(_QWORD *)&v56[6] == 0x736574756F722FLL )
              {
                sub_4015F0(
                  fd,
                  0x193u,
                  "Forbidden",
                  "application/json",
                  "{\"error\":\"forbidden\",\"reason\":\"lease scope denied\"}\n");
                goto LABEL_76;
              }
              if ( *(_QWORD *)v56 == 0x7363697274656D2FLL && !v56[8]
                || *(_QWORD *)v56 == 0x762F67756265642FLL && *(_DWORD *)&v56[8] == 7565921 )
              {
                v38 = "http_requests_total 128\nworker_events_total 0\npolicy_reject_total 0\nheap_sample_enabled 0\n";
              }
              else if ( *(_QWORD *)v56 == 0x2D7265767265732FLL && *(_QWORD *)&v56[7] == 0x7375746174732DLL
                     || *(_QWORD *)v56 == 0x6F666E697068702FLL && *(_QWORD *)&v56[5] == 0x7068702E6F666ELL
                     || *(_QWORD *)v56 == 0x737265646165682FLL && !v56[8] )
              {
                v38 = "header table: compacted\nsapi: cli-server-compatible\nbucket pressure: nominal\n";
              }
              else
              {
                if ( !(*(_QWORD *)&v56[8] ^ 0x6165682F666F7270LL | *(_QWORD *)v56 ^ 0x702F67756265642FLL)
                  && *(_WORD *)&v56[16] == 112
                  || !(*(_QWORD *)&v56[8] ^ 0x656D6765732F6568LL | *(_QWORD *)v56 ^ 0x6361632F7261762FLL)
                  && *(_DWORD *)&v56[15] == 7630437
                  || *(_QWORD *)v56 == 0x706165682F6D5F2FLL && !v56[8] )
                {
                  if ( !fork() )
                  {
                    alarm(2u);
                    v41 = strcasestr(s, "\r\nX-Heap-Profile:");
                    if ( !v41 )
                      v41 = "empty";
                    snprintf(src, 0x400uLL, "%s", v41);
                    v42 = malloc(0x40uLL);
                    v43 = (char *)malloc(0x40uLL);
                    v44 = v43;
                    if ( v42 && v43 )
                    {
                      si128 = _mm_load_si128((const __m128i *)&xmmword_4046D0);
                      v43[63] = 0;
                      *((__m128i *)v43 + 2) = si128;
                      *(__m128i *)v43 = si128;
                      *((__m128i *)v43 + 1) = si128;
                      *(__m128i *)(v43 + 47) = si128;
                      free(v42);
                      v46 = strlen(src);
                      if ( v46 >= 8 )
                      {
                        *(_QWORD *)((char *)v42 + v46 - 8) = *(_QWORD *)&v57[v46 + 248];
                        qmemcpy(v42, src, 8LL * ((v46 - 1) >> 3));
                      }
                      else if ( (v46 & 4) != 0 )
                      {
                        *v42 = *(_DWORD *)src;
                        *(_DWORD *)((char *)v42 + v46 - 4) = *(_DWORD *)&v57[v46 + 252];
                      }
                      else if ( v46 )
                      {
                        *(_BYTE *)v42 = src[0];
                        if ( (v46 & 2) != 0 )
                          *(_WORD *)((char *)v42 + v46 - 2) = *(_WORD *)&v57[v46 + 254];
                      }
                      snprintf(v57, 0x100uLL, "{\"lane\":\"heap\",\"sample\":\"%.28s\",\"status\":\"buffered\"}\n", v44);
                      sub_4015F0(fd, 0xC8u, "OK", "application/json", v57);
                      free(v44);
                      _exit(0);
                    }
                    _exit(1);
                  }
                  goto LABEL_76;
                }
                if ( !(*(_QWORD *)&v56[8] ^ 0x6F72702F666F7270LL | *(_QWORD *)v56 ^ 0x702F67756265642FLL)
                  && *(_QWORD *)&v56[13] == 0x656C69666F7270LL
                  || !strcmp(v56, "/ops/core")
                  || !strcmp(v56, "/_m/stack") )
                {
                  if ( !fork() )
                  {
                    alarm(2u);
                    v39 = strcasestr(s, "\r\nX-Replay-Token:");
                    if ( !v39 )
                      v39 = "empty";
                    qmemcpy(v54, "BLYRANACTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT", sizeof(v54));
                    snprintf(src, 0x300uLL, "%s", v39);
                    v40 = stpcpy(v53, src);
                    snprintf(
                      v57,
                      0x100uLL,
                      "{\"lane\":\"stack\",\"stored\":%zu,\"canary\":\"%016llx\",\"queued\":false}\n",
                      v40 - v53,
                      v54[0]);
                    sub_4015F0(fd, 0xC8u, "OK", "application/json", v57);
                    _exit(0);
                  }
                  goto LABEL_76;
                }
                if ( strcmp(v56, "/_m/symbols") && strcmp(v56, "/proc/self/maps") )
                {
                  if ( !strcmp(v56, "/.env")
                    || !strcmp(v56, "/config.yml")
                    || !strcmp(v56, "/backup.tar.gz")
                    || !strcmp(v56, "/admin")
                    || !strcmp(v56, "/admin/flag")
                    || !strcmp(v56, "/internal/flag")
                    || strcmp(v56, "/.well-known/node") && strcmp(v56, "/v1/lease") && strcmp(v56, "/api/canary/replay") )
                  {
                    sub_4015F0(fd, 0x194u, "Not Found", "text/plain", "not found\n");
                  }
                  else
                  {
                    sub_4015F0(
                      fd,
                      0xCAu,
                      "Accepted",
                      "application/json",
                      "{\"queued\":true,\"applied\":false,\"reason\":\"signed lease required\"}\n");
                  }
                  goto LABEL_76;
                }
                snprintf(
                  src,
                  0x300uLL,
                  "00400000-00407000 r-xp edge-httpd\n"
                  "00606000-00607000 rw-p edge-httpd\n"
                  "0000000000401010 %s\n"
                  "0000000000401337 %s\n"
                  "00007ffff7e12345 %s\n"
                  "note: stale crash image, not live process\n",
                  "win",
                  "ret2dlresolve",
                  "one_gadget");
                v38 = src;
              }
            }
            sub_4015F0(fd, 0xC8u, "OK", "text/plain", v38);
            goto LABEL_76;
          }
          sub_4015F0(
            fd,
            0xC8u,
            "OK",
            "text/html; charset=utf-8",
            "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,init"
            "ial-scale=1\"><title>I Love Proxy</title><style>*{box-sizing:border-box}body{margin:0;background:#0d1117;col"
            "or:#d9e2ea;font:14px/1.45 system-ui,Segoe UI,sans-serif}.top{height:56px;display:flex;align-items:center;gap"
            ":16px;padding:0 24px;border-bottom:1px solid #24313c;background:#131a22}.brand{font-size:17px;font-weight:80"
            "0}.tag{border:1px solid #354756;border-radius:4px;padding:4px 8px;color:#9eb1bf;background:#101820}.wrap{max"
            "-width:1180px;margin:0 auto;padding:26px 20px}.hero{display:grid;grid-template-columns:1fr 360px;gap:22px;al"
            "ign-items:stretch}.copy{padding:6px 0 0}h1{font-size:34px;line-height:1.05;margin:0 0 10px;letter-spacing:0}"
            ".sub{max-width:680px;color:#9fb0bc;margin:0 0 18px}.chips{display:flex;flex-wrap:wrap;gap:8px}.chip{border:1"
            "px solid #2f3d49;border-radius:4px;padding:6px 9px;background:#121a22;color:#aec1ce}.flow{border:1px solid #"
            "2b3b48;border-radius:6px;background:#121922;padding:18px;min-height:210px}.node{border:1px solid #405467;bor"
            "der-radius:4px;padding:12px;background:#0e151d;margin:0 0 14px}.node b{display:block;font-size:13px}.node sp"
            "an{display:block;color:#8fa2b1;font-size:12px;margin-top:4px}.pipe{height:22px;margin:-3px 0 11px;border-lef"
            "t:2px solid #5aa2d6;position:relative;left:22px}.pipe:after{content:'';position:absolute;bottom:-2px;left:-5"
            "px;border:5px solid transparent;border-top-color:#5aa2d6}.grid{display:grid;grid-template-columns:1.35fr .65"
            "fr;gap:18px;margin-top:20px}.panel{border:1px solid #2a3640;border-radius:6px;background:#151c24;padding:18p"
            "x}h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:#91a3b0;margin:0 0 12px}.metric{disp"
            "lay:grid;grid-template-columns:repeat(3,1fr);gap:10px}.metric div{background:#101720;border:1px solid #25323"
            "c;border-radius:4px;padding:14px}.k{color:#8fa1ad;font-size:12px}.v{font-size:22px;margin-top:6px}.ok{color:"
            "#76d49b}.warn{color:#e4c46a}.cold{color:#76b7e8}table{width:100%;border-collapse:collapse;margin-top:12px}td"
            ",th{padding:9px;border-bottom:1px solid #27343e;text-align:left}code{color:#b9d6ff}.mono{font-family:ui-mono"
            "space,SFMono-Regular,Consolas,monospace;color:#b9d6ff}@media(max-width:820px){.hero,.grid{grid-template-colu"
            "mns:1fr}.metric{grid-template-columns:1fr}h1{font-size:29px}.top{padding:0 16px}.wrap{padding:22px 16px}}</s"
            "tyle></head><body><div class=\"top\"><div class=\"brand\">I Love Proxy</div><div class=\"tag\">edge-httpd</d"
            "iv><div class=\"tag\">policy sealed</div></div><main class=\"wrap\"><section class=\"hero\"><div class=\"cop"
            "y\"><h1>Proxy Control Plane</h1><p class=\"sub\">A compact edge service for request normalization, upstream "
            "health checks, and readonly traffic inspection.</p><div class=\"chips\"><span class=\"chip\">HTTP ingress</s"
            "pan><span class=\"chip\">header filter</span><span class=\"chip\">upstream pool</span><span class=\"chip\">s"
            "ealed policy</span></div></div><div class=\"flow\"><div class=\"node\"><b>Client</b><span>normalized request"
            " stream</span></div><div class=\"pipe\"></div><div class=\"node\"><b>Proxy Edge</b><span>header rules and po"
            "licy checks</span></div><div class=\"pipe\"></div><div class=\"node\"><b>Upstream</b><span>health-gated serv"
            "ice pool</span></div></div></section><div class=\"grid\"><section class=\"panel\"><h2>Runtime</h2><div class"
            "=\"metric\"><div><div class=\"k\">Ingress</div><div class=\"v ok\">online</div></div><div><div class=\"k\">P"
            "olicy</div><div class=\"v warn\">sealed</div></div><div><div class=\"k\">Pool</div><div class=\"v cold\">rea"
            "dy</div></div></div><table><tr><th>Check</th><th>State</th><th>Note</th></tr><tr><td>Header map</td><td>clea"
            "n</td><td>compacted</td></tr><tr><td>Replay</td><td>disabled</td><td>maintenance only</td></tr><tr><td>Conso"
            "le</td><td>readonly</td><td>operator view</td></tr></table></section><section class=\"panel\"><h2>Monitor</h"
            "2><p>External write actions are disabled from this console. Lease operations require signed material.</p><p "
            "class=\"mono\">GET /healthz</p></section></div></main></body></html>");
LABEL_76:
          free(s);
          goto LABEL_64;
        }
LABEL_77:
        v21[v24] = v22[v24];
        goto LABEL_32;
      }
      v48 = v16;
      v26 = (char *)&unk_406320 + 524 * v16;
      v27 = src;
      v28 = v26;
      v29 = strlen(v26);
      if ( v29 > 0xFF )
        v29 = 255LL;
      if ( v29 >= 8 )
      {
        qmemcpy(src, v26, 8 * (v29 >> 3));
        v28 = &v26[8 * (v29 >> 3)];
        v27 = &src[8 * (v29 >> 3)];
      }
      v30 = 0LL;
      if ( (v29 & 4) != 0 )
      {
        *(_DWORD *)v27 = *(_DWORD *)v28;
        v30 = 4LL;
        if ( (v29 & 2) == 0 )
        {
LABEL_74:
          if ( (v29 & 1) == 0 )
          {
LABEL_75:
            src[v29] = 0;
            v31 = dword_406420[131 * v48];
            pthread_mutex_unlock(&mutex);
            sub_401680(fd, src, v31, s, v2, n, i);
            goto LABEL_76;
          }
LABEL_82:
          v27[v30] = v28[v30];
          goto LABEL_75;
        }
      }
      else if ( (v29 & 2) == 0 )
      {
        goto LABEL_74;
      }
      *(_WORD *)&v27[v30] = *(_WORD *)&v28[v30];
      v30 += 2LL;
      if ( (v29 & 1) == 0 )
        goto LABEL_75;
      goto LABEL_82;
    }
  }
  if ( i <= 0x5FFF )
    goto LABEL_3;
LABEL_64:
  free(v2);
LABEL_65:
  close(fd);
  return 0LL;
}


// --- Function: start_routine ---
void *__fastcall start_routine(void *a1)
{
  int v1; // ebx
  int v2; // ebp
  ssize_t v3; // rax
  ssize_t v4; // rbx
  char v5; // r13
  __int16 v6; // r14
  __int16 v7; // r15
  unsigned __int32 v8; // esi
  __int16 v9; // ebx^2
  unsigned __int32 v10; // er15
  unsigned __int32 v11; // er14
  int v12; // edx
  int v13; // eax
  int v14; // ecx
  bool v15; // zf
  int v16; // eax
  unsigned __int64 v17; // r14
  unsigned __int64 v18; // r15
  unsigned __int64 v19; // rax
  char v20; // bl
  __int64 v21; // rdi
  int v22; // esi
  __int64 v23; // rax
  char v24; // dl
  int v25; // esi
  __int64 v26; // rax
  char *v27; // r14
  char v28; // dl
  size_t v29; // rbx
  char *v30; // r14
  char *v31; // rax
  char *v32; // rax
  char *v33; // rax
  int v34; // eax
  int v35; // er15
  char *v36; // rdx
  int v37; // eax
  __int64 v38; // rdx
  char *v39; // rax
  char *v40; // rbx
  size_t v41; // rax
  __int64 v42; // r15
  int v43; // edx
  int *v45; // rax
  unsigned int v46; // [rsp+0h] [rbp-848h]
  unsigned __int32 v47; // [rsp+0h] [rbp-848h]
  int v48; // [rsp+0h] [rbp-848h]
  char v49; // [rsp+8h] [rbp-840h]
  char *v50; // [rsp+8h] [rbp-840h]
  __int64 v51; // [rsp+8h] [rbp-840h]
  struct sockaddr addr; // [rsp+20h] [rbp-828h] BYREF
  char s[256]; // [rsp+30h] [rbp-818h] BYREF
  char haystack[256]; // [rsp+130h] [rbp-718h] BYREF
  unsigned int buf; // [rsp+230h] [rbp-618h] BYREF
  char v56; // [rsp+234h] [rbp-614h] BYREF
  char v57; // [rsp+235h] [rbp-613h]
  unsigned int v58; // [rsp+236h] [rbp-612h]
  unsigned int v59[387]; // [rsp+23Ah] [rbp-60Eh]

  v1 = *(_DWORD *)a1;
  *(_QWORD *)&addr.sa_data[2] = 0LL;
  addr.sa_family = 2;
  *(_DWORD *)&addr.sa_data[10] = 0;
  v2 = socket(2, 2, 0);
  *(_WORD *)addr.sa_data = __ROL2__(v1, 8);
  if ( bind(v2, &addr, 0x10u) >= 0 )
  {
    while ( 1 )
    {
      while ( 1 )
      {
        while ( 1 )
        {
          while ( 1 )
          {
            while ( 1 )
            {
              do
              {
                v3 = recvfrom(v2, &buf, 0x5DCuLL, 0, 0LL, 0LL);
                v4 = v3;
              }
              while ( v3 <= 0 );
              if ( v3 != 14 )
                break;
              if ( _byteswap_ulong(buf) == __ROR4__(__ROL4__(-1990970857, 9), 9) && v56 == 3 && v57 == 54 )
              {
                v9 = HIWORD(v58);
                v10 = _byteswap_ulong(v59[0]);
                v11 = _byteswap_ulong(v58);
                if ( v10 == (unsigned int)sub_401530((__int64)&v56, 6LL, v11 ^ 0xA7) )
                {
                  pthread_mutex_lock(&stru_4061A0);
                  v12 = __ROL4__(73244475 * (v11 ^ 0x7F4A7C15) + 655360001, (HIBYTE(v9) & 7) + 5);
                  v13 = __ROR4__(v11 - 1513939411, (v9 & 7) + 3);
                  v14 = v13 ^ v12;
                  v15 = v12 == v13;
                  v16 = 826366247;
                  if ( !v15 )
                    v16 = v14;
                  dword_406180 = v16;
                  pthread_mutex_unlock(&stru_4061A0);
                }
              }
            }
            if ( (unsigned __int64)v3 > 0xF
              && __ROR4__(__ROL4__(-1990970857, 9), 9) == _byteswap_ulong(buf)
              && v56 == 3
              && v57 == 113 )
            {
              v5 = v58;
              v6 = HIWORD(v58);
              v7 = v59[0];
              v46 = *(unsigned int *)((char *)v59 + 2);
              v49 = BYTE1(v58);
              if ( (v58 & 0x22) == 34 && HIWORD(v58) && LOWORD(v59[0]) )
                break;
            }
          }
          pthread_mutex_lock(&stru_4061A0);
          v8 = _byteswap_ulong(v46);
          if ( dword_406180 )
          {
            if ( dword_406180 == v8 )
              break;
          }
          pthread_mutex_unlock(&stru_4061A0);
        }
        pthread_mutex_unlock(&stru_4061A0);
        v17 = (unsigned __int16)__ROL2__(v6, 8);
        v18 = (unsigned __int16)__ROL2__(v7, 8);
        v19 = (unsigned __int16)v17 + (unsigned __int64)(unsigned __int16)v18;
        if ( v4 == v19 + 20 )
        {
          v20 = v49 ^ 0xA7;
          v47 = _byteswap_ulong(*(unsigned int *)((char *)&v59[1] + v19 + 2));
          if ( (unsigned int)sub_401530((__int64)&v56, v19 + 12, v49 ^ 0xA7u) == v47 )
          {
            v21 = 255LL;
            v22 = 49;
            if ( v17 <= 0xFF )
              v21 = v17;
            v23 = 0LL;
            do
            {
              v24 = v22 ^ *((_BYTE *)&v59[1] + v23 + 2);
              v22 += 13;
              s[v23++] = v20 ^ v24;
            }
            while ( v23 != v21 );
            s[v23] = 0;
            v25 = 49;
            if ( v18 > 0xFF )
              v18 = 255LL;
            v26 = 0LL;
            v27 = (char *)&buf + v17;
            do
            {
              v28 = v25 ^ v27[v26 + 16];
              v25 += 13;
              haystack[v26++] = v20 ^ v28;
            }
            while ( v18 != v26 );
            haystack[v18] = 0;
            v29 = strlen(s);
            if ( v29 - 2 <= 0xFD
              && s[0] == 47
              && !strstr(s, "..")
              && !strstr(s, "//")
              && !strchr(s, 92)
              && ((v5 & 8) == 0 || strncmp(s, "/admin", 6uLL)) )
            {
              v30 = haystack;
              v31 = strstr(haystack, "://");
              if ( v31 )
                v30 = v31 + 3;
              v32 = strchr(v30, 47);
              if ( v32 )
                *v32 = 0;
              v33 = strrchr(v30, 58);
              if ( v33 )
              {
                *v33 = 0;
                v34 = strtol(v33 + 1, 0LL, 10);
                v48 = v34;
                if ( *v30 )
                {
                  if ( (unsigned int)(v34 - 1) <= 0xFFFE && (v5 & 4) == 0 )
                    break;
                }
              }
            }
          }
        }
      }
      v35 = 0;
      pthread_mutex_lock(&mutex);
      v36 = s1;
      do
      {
        if ( *((_DWORD *)v36 + 130) )
        {
          v50 = v36;
          v37 = strcmp(v36, s);
          v36 = v50;
          if ( !v37 )
            goto LABEL_50;
        }
        ++v35;
        v36 += 524;
      }
      while ( v35 != 48 );
      v45 = dword_406428;
      v35 = 0;
      while ( *v45 )
      {
        ++v35;
        v45 += 131;
        if ( v35 == 48 )
          goto LABEL_63;
      }
LABEL_50:
      v38 = 524LL * v35;
      v39 = &s1[v38];
      if ( (unsigned int)v29 >= 8 )
      {
        *(_QWORD *)&s1[524 * v35] = *(_QWORD *)s;
        *(_QWORD *)&v39[(unsigned int)v29 - 8] = *(_QWORD *)&addr.sa_data[(unsigned int)v29 + 6];
        qmemcpy(
          (void *)((unsigned __int64)(v39 + 8) & 0xFFFFFFFFFFFFFFF8LL),
          (const void *)(s - &v39[-((unsigned __int64)(v39 + 8) & 0xFFFFFFFFFFFFFFF8LL)]),
          8LL * (((unsigned int)v29 + (_DWORD)v39 - (((_DWORD)v39 + 8) & 0xFFFFFFF8)) >> 3));
      }
      else if ( (v29 & 4) != 0 )
      {
        *(_DWORD *)&s1[524 * v35] = *(_DWORD *)s;
        *(_DWORD *)&v39[(unsigned int)v29 - 4] = *(_DWORD *)&addr.sa_data[(unsigned int)v29 + 10];
      }
      else if ( (_DWORD)v29 )
      {
        s1[524 * v35] = s[0];
        if ( (v29 & 2) != 0 )
          *(_WORD *)&v39[(unsigned int)v29 - 2] = *(_WORD *)&addr.sa_data[(unsigned int)v29 + 12];
      }
      s1[v38 + v29] = 0;
      v40 = (char *)&unk_406320 + v38;
      v51 = v38 + 256;
      v41 = strlen(v30);
      if ( v41 > 0xFF )
        v41 = 255LL;
      if ( v41 >= 8 )
      {
        *(_QWORD *)&s1[v51] = *(_QWORD *)v30;
        *(_QWORD *)&v40[v41 - 8] = *(_QWORD *)&v30[v41 - 8];
        qmemcpy(
          (void *)((unsigned __int64)(v40 + 8) & 0xFFFFFFFFFFFFFFF8LL),
          (const void *)(v30 - &v40[-((unsigned __int64)(v40 + 8) & 0xFFFFFFFFFFFFFFF8LL)]),
          8 * ((unsigned __int64)&v40[v41 - ((unsigned __int64)(v40 + 8) & 0xFFFFFFFFFFFFFFF8LL)] >> 3));
      }
      else if ( (v41 & 4) != 0 )
      {
        *(_DWORD *)&s1[v51] = *(_DWORD *)v30;
        *(_DWORD *)&v40[v41 - 4] = *(_DWORD *)&v30[v41 - 4];
      }
      else if ( v41 )
      {
        s1[v51] = *v30;
        if ( (v41 & 2) != 0 )
          *(_WORD *)&v40[v41 - 2] = *(_WORD *)&v30[v41 - 2];
      }
      v42 = 131LL * v35;
      v43 = dword_406158;
      s1[v41 + v51] = 0;
      dword_406420[v42] = v48;
      dword_406158 = v43 + 1;
      dword_406424[v42] = v43;
      dword_406428[v42] = 1;
LABEL_63:
      pthread_mutex_unlock(&mutex);
    }
  }
  perror("udp bind");
  return 0LL;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


