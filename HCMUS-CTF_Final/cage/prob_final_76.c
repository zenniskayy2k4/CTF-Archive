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


// --- Function: .__stack_chk_fail ---
// attributes: thunk
void __noreturn __stack_chk_fail()
{
  _stack_chk_fail();
}


// --- Function: .mmap ---
// attributes: thunk
void *mmap(void *addr, size_t len, int prot, int flags, int fd, __off_t offset)
{
  return mmap(addr, len, prot, flags, fd, offset);
}


// --- Function: .htons ---
// attributes: thunk
uint16_t htons(uint16_t hostshort)
{
  return htons(hostshort);
}


// --- Function: .htonl ---
// attributes: thunk
uint32_t htonl(uint32_t hostlong)
{
  return htonl(hostlong);
}


// --- Function: .memset ---
// attributes: thunk
void *memset(void *s, int c, size_t n)
{
  return memset(s, c, n);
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


// --- Function: .memcpy ---
// attributes: thunk
void *memcpy(void *dest, const void *src, size_t n)
{
  return memcpy(dest, src, n);
}


// --- Function: .__sysv_signal ---
// attributes: thunk
__sighandler_t __sysv_signal(int sig, __sighandler_t handler)
{
  return _sysv_signal(sig, handler);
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


// --- Function: .setgid ---
// attributes: thunk
int setgid(__gid_t gid)
{
  return setgid(gid);
}


// --- Function: .accept ---
// attributes: thunk
int accept(int fd, struct sockaddr *addr, socklen_t *addr_len)
{
  return accept(fd, addr, addr_len);
}


// --- Function: .exit ---
// attributes: thunk
void __noreturn exit(int status)
{
  exit(status);
}


// --- Function: .setuid ---
// attributes: thunk
int setuid(__uid_t uid)
{
  return setuid(uid);
}


// --- Function: .ntohl ---
// attributes: thunk
uint32_t ntohl(uint32_t netlong)
{
  return ntohl(netlong);
}


// --- Function: .__cxa_finalize ---
// attributes: thunk
int __fastcall __cxa_finalize(void *a1)
{
  return _cxa_finalize(a1);
}


// --- Function: .fork ---
// attributes: thunk
__pid_t fork(void)
{
  return fork();
}


// --- Function: .socket ---
// attributes: thunk
int socket(int domain, int type, int protocol)
{
  return socket(domain, type, protocol);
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
  _libc_start_main(main, v4, &retaddr, 0LL, 0LL, a3, &v5);
  __halt();
}


// --- Function: sub_530 ---
FILE **sub_530()
{
  return &stdout;
}


// --- Function: sub_560 ---
__int64 sub_560()
{
  return 0LL;
}


// --- Function: sub_5A0 ---
FILE **sub_5A0()
{
  FILE **result; // rax

  if ( !byte_4010 )
  {
    if ( &_cxa_finalize )
      __cxa_finalize(&off_3D00);
    result = sub_530();
    byte_4010 = 1;
  }
  return result;
}


// --- Function: sub_5E0 ---
// attributes: thunk
__int64 sub_5E0()
{
  return sub_560();
}


// --- Function: sub_5E9 ---
__int64 __fastcall sub_5E9(int a1, __int64 a2, unsigned __int64 a3)
{
  unsigned __int64 i; // [rsp+20h] [rbp-10h]
  ssize_t v6; // [rsp+28h] [rbp-8h]

  for ( i = 0LL; i < a3; i += v6 )
  {
    v6 = read(a1, (void *)(i + a2), a3 - i);
    if ( v6 <= 0 )
      return 0xFFFFFFFFLL;
  }
  return 0LL;
}


// --- Function: sub_654 ---
__int64 __fastcall sub_654(int a1, __int64 a2, unsigned __int64 a3)
{
  unsigned __int64 i; // [rsp+20h] [rbp-10h]
  ssize_t v6; // [rsp+28h] [rbp-8h]

  for ( i = 0LL; i < a3; i += v6 )
  {
    v6 = write(a1, (const void *)(i + a2), a3 - i);
    if ( v6 <= 0 )
      return 0xFFFFFFFFLL;
  }
  return 0LL;
}


// --- Function: sub_6BF ---
__int64 __fastcall sub_6BF(unsigned int *a1)
{
  return _byteswap_ulong(*a1);
}


// --- Function: sub_70E ---
unsigned __int64 __fastcall sub_70E(int a1, char a2, int a3, __int64 a4, unsigned int a5)
{
  char s[24]; // [rsp+20h] [rbp-20h] BYREF
  unsigned __int64 v10; // [rsp+38h] [rbp-8h]

  v10 = __readfsqword(0x28u);
  memset(s, 0, 0x10uLL);
  s[0] = 0x80;
  s[1] = a2;
  s[4] = HIBYTE(a3);
  s[5] = BYTE2(a3);
  s[6] = BYTE1(a3);
  s[7] = a3;
  s[8] = HIBYTE(a5);
  s[9] = BYTE2(a5);
  s[10] = BYTE1(a5);
  s[11] = a5;
  if ( (unsigned int)sub_654(a1, (__int64)s, 0x10uLL) )
    _exit(0);
  if ( a5 && (unsigned int)sub_654(a1, a4, a5) )
    _exit(0);
  return v10 - __readfsqword(0x28u);
}


// --- Function: sub_7FE ---
unsigned __int64 __fastcall sub_7FE(int a1, __int64 a2, __int64 a3, unsigned int a4)
{
  unsigned int v4; // eax
  char v8; // [rsp+2Ah] [rbp-6h]
  unsigned __int8 v9; // [rsp+2Bh] [rbp-5h]
  unsigned int i; // [rsp+2Ch] [rbp-4h]
  unsigned int v11; // [rsp+2Ch] [rbp-4h]

  for ( i = 0; a4 >= i + 2; i = v9 + v11 )
  {
    v8 = *(_BYTE *)(i + a3);
    v4 = i + 1;
    v11 = i + 2;
    v9 = *(_BYTE *)(v4 + a3);
    if ( a4 < v9 + v11 )
      break;
    if ( v8 == 1 )
    {
      if ( v9 <= 4u )
        memcpy((void *)(a2 + 12), (const void *)(v11 + a3), v9);
      *(_DWORD *)(a2 + 12) = ntohl(*(_DWORD *)(a2 + 12));
    }
  }
  return sub_70E(a1, 1, 0, 0LL, 0);
}


// --- Function: sub_8DC ---
unsigned __int64 __fastcall sub_8DC(int a1, __int64 a2, unsigned int *a3, unsigned int a4)
{
  unsigned int v5; // [rsp+2Ch] [rbp-4h]

  if ( a4 <= 3 )
    return sub_70E(a1, 2, 1, 0LL, 0);
  v5 = sub_6BF(a3);
  if ( *(_QWORD *)(a2 + 24) < (unsigned __int64)v5 )
    return sub_70E(a1, 2, 1, 0LL, 0);
  *(_DWORD *)(a2 + 20) = v5;
  return sub_70E(a1, 2, 0, 0LL, 0);
}


// --- Function: sub_984 ---
unsigned __int64 __fastcall sub_984(int a1, __int64 a2, const void *a3, unsigned int a4)
{
  if ( *(_QWORD *)(a2 + 24) < (unsigned __int64)a4
    || *(_QWORD *)(a2 + 24) - (unsigned __int64)a4 < *(unsigned int *)(a2 + 20) )
  {
    return sub_70E(a1, 3, 1, 0LL, 0);
  }
  memcpy((void *)(*(unsigned int *)(a2 + 20) + *(_QWORD *)(a2 + 64)), a3, a4);
  ++*(_DWORD *)(a2 + 16);
  return sub_70E(a1, 3, 0, 0LL, 0);
}


// --- Function: sub_A3F ---
unsigned __int64 __fastcall sub_A3F(int a1, __int64 a2, const void *a3, unsigned int a4)
{
  if ( a4 > 0x20 )
    return sub_70E(a1, 4, 1, 0LL, 0);
  memcpy((void *)(*(unsigned int *)(a2 + 20) + a2 + 32), a3, a4);
  return sub_70E(a1, 4, 0, 0LL, 0);
}


// --- Function: sub_AC3 ---
unsigned __int64 __fastcall sub_AC3(int a1, __int64 a2, unsigned int *a3, unsigned int a4)
{
  unsigned int v5; // [rsp+2Ch] [rbp-4h]

  if ( a4 <= 3 )
    return sub_70E(a1, 5, 1, 0LL, 0);
  v5 = sub_6BF(a3);
  if ( v5 > 0x20 )
    return sub_70E(a1, 5, 1, 0LL, 0);
  else
    return sub_70E(a1, 5, 0, a2 + 32, v5);
}


// --- Function: sub_B5D ---
unsigned __int64 __fastcall sub_B5D(int a1, __int64 a2, unsigned __int8 *a3, unsigned int a4)
{
  unsigned __int8 v5; // [rsp+2Fh] [rbp-1h]

  if ( !a4 )
    return sub_70E(a1, 7, 1, 0LL, 0);
  v5 = *a3;
  if ( *a3 > 0x10u )
    v5 = 16;
  if ( a4 < (unsigned int)v5 + 1 )
    return sub_70E(a1, 7, 1, 0LL, 0);
  memcpy((void *)(a2 + 72), a3 + 1, v5);
  return sub_70E(a1, 7, 0, 0LL, 0);
}


// --- Function: sub_C1B ---
unsigned __int64 __fastcall sub_C1B(int a1, int *a2)
{
  int v3[2]; // [rsp+20h] [rbp-10h] BYREF
  unsigned __int64 v4; // [rsp+28h] [rbp-8h]

  v4 = __readfsqword(0x28u);
  v3[0] = *a2;
  v3[1] = a2[4];
  sub_70E(a1, 8, 0, (__int64)v3, 8u);
  return v4 - __readfsqword(0x28u);
}


// --- Function: sub_C95 ---
void __fastcall __noreturn sub_C95(int a1)
{
  unsigned __int8 v1; // [rsp+13h] [rbp-102Dh]
  unsigned int v2; // [rsp+14h] [rbp-102Ch]
  _QWORD *v3; // [rsp+18h] [rbp-1028h]
  char v4[8]; // [rsp+20h] [rbp-1020h] BYREF
  unsigned int v5; // [rsp+28h] [rbp-1018h] BYREF
  unsigned int v6[1026]; // [rsp+30h] [rbp-1010h] BYREF
  unsigned __int64 v7; // [rsp+1038h] [rbp-8h]

  v7 = __readfsqword(0x28u);
  alarm(0x1Eu);
  v3 = calloc(1uLL, 0x58uLL);
  if ( !v3 )
    _exit(0);
  *(_DWORD *)v3 = -1059141010;
  v3[8] = qword_4018;
  v3[3] = 0x100000LL;
  *((_DWORD *)v3 + 5) = 0;
  while ( 1 )
  {
    while ( 1 )
    {
      if ( (unsigned int)sub_5E9(a1, (__int64)v4, 0x10uLL)
        || (v1 = v4[1], v2 = sub_6BF(&v5), v2 > 0x1000)
        || v2 && (unsigned int)sub_5E9(a1, (__int64)v6, v2) )
      {
        exit(0);
      }
      if ( v1 != 8 )
        break;
      sub_C1B(a1, (int *)v3);
    }
    if ( v1 > 8u )
    {
LABEL_27:
      sub_70E(a1, v1, 1, 0LL, 0);
    }
    else if ( v1 == 7 )
    {
      sub_B5D(a1, (__int64)v3, (unsigned __int8 *)v6, v2);
    }
    else
    {
      if ( v1 > 7u )
        goto LABEL_27;
      switch ( v1 )
      {
        case 6u:
          sub_70E(a1, 6, 0, 0LL, 0);
          exit(0);
        case 5u:
          sub_AC3(a1, (__int64)v3, v6, v2);
          break;
        case 4u:
          sub_A3F(a1, (__int64)v3, v6, v2);
          break;
        case 3u:
          sub_984(a1, (__int64)v3, v6, v2);
          break;
        case 1u:
          sub_7FE(a1, (__int64)v3, (__int64)v6, v2);
          break;
        case 2u:
          sub_8DC(a1, (__int64)v3, v6, v2);
          break;
        default:
          goto LABEL_27;
      }
    }
  }
}


// --- Function: main ---
__int64 __fastcall main(int a1, char **a2, char **a3)
{
  __gid_t v4; // eax
  int optval; // [rsp+Ch] [rbp-34h] BYREF
  int fd; // [rsp+10h] [rbp-30h]
  int v7; // [rsp+14h] [rbp-2Ch]
  __gid_t gid; // [rsp+18h] [rbp-28h]
  struct sockaddr s; // [rsp+20h] [rbp-20h] BYREF
  unsigned __int64 v11; // [rsp+38h] [rbp-8h]

  v11 = __readfsqword(0x28u);
  setvbuf(stdout, 0LL, 2, 0LL);
  __sysv_signal(17, (__sighandler_t)((char *)&dword_0 + 1));
  qword_4018 = (__int64)mmap(0LL, 0x100000uLL, 3, 34, -1, 0LL);
  if ( qword_4018 == -1 )
    return 1LL;
  fd = socket(2, 1, 0);
  if ( fd < 0 )
    return 1LL;
  optval = 1;
  setsockopt(fd, 1, 2, &optval, 4u);
  memset(&s, 0, sizeof(s));
  s.sa_family = 2;
  *(_DWORD *)&s.sa_data[2] = htonl(0);
  *(_WORD *)s.sa_data = htons(0x1388u);
  if ( bind(fd, &s, 0x10u) < 0 )
    return 1LL;
  if ( listen(fd, 16) >= 0 )
  {
    while ( 1 )
    {
      do
        v7 = accept(fd, 0LL, 0LL);
      while ( v7 < 0 );
      v4 = dword_4004++;
      gid = v4;
      if ( (unsigned int)dword_4004 > 0x773593FF )
        dword_4004 = 100000;
      if ( !fork() )
      {
        close(fd);
        if ( !setgid(gid) && !setuid(gid) )
          sub_C95(v7);
        _exit(0);
      }
      close(v7);
    }
  }
  return 1LL;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


