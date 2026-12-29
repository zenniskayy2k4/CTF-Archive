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


// --- Function: sub_1030 ---
void sub_1030()
{
  sub_1020();
}


// --- Function: sub_1040 ---
void sub_1040()
{
  sub_1020();
}


// --- Function: sub_1050 ---
void sub_1050()
{
  sub_1020();
}


// --- Function: sub_1060 ---
void sub_1060()
{
  sub_1020();
}


// --- Function: sub_1070 ---
void sub_1070()
{
  sub_1020();
}


// --- Function: sub_1080 ---
void sub_1080()
{
  sub_1020();
}


// --- Function: sub_1090 ---
void sub_1090()
{
  sub_1020();
}


// --- Function: sub_10A0 ---
void sub_10A0()
{
  sub_1020();
}


// --- Function: sub_10B0 ---
void sub_10B0()
{
  sub_1020();
}


// --- Function: sub_10C0 ---
void sub_10C0()
{
  sub_1020();
}


// --- Function: sub_10D0 ---
void sub_10D0()
{
  sub_1020();
}


// --- Function: sub_10E0 ---
void sub_10E0()
{
  sub_1020();
}


// --- Function: sub_10F0 ---
void sub_10F0()
{
  sub_1020();
}


// --- Function: sub_1100 ---
void sub_1100()
{
  sub_1020();
}


// --- Function: sub_1110 ---
void sub_1110()
{
  sub_1020();
}


// --- Function: sub_1120 ---
void sub_1120()
{
  sub_1020();
}


// --- Function: sub_1130 ---
void sub_1130()
{
  sub_1020();
}


// --- Function: sub_1140 ---
void sub_1140()
{
  sub_1020();
}


// --- Function: sub_1150 ---
void sub_1150()
{
  sub_1020();
}


// --- Function: __cxa_finalize ---
// attributes: thunk
int __fastcall _cxa_finalize(void *a1)
{
  return __cxa_finalize(a1);
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: .__errno_location ---
// attributes: thunk
int *__errno_location(void)
{
  return _errno_location();
}


// --- Function: .__isoc23_strtoull ---
// attributes: thunk
__int64 __isoc23_strtoull()
{
  return _isoc23_strtoull();
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: .fclose ---
// attributes: thunk
int fclose(FILE *stream)
{
  return fclose(stream);
}


// --- Function: .__stack_chk_fail ---
// attributes: thunk
void __noreturn __stack_chk_fail()
{
  _stack_chk_fail();
}


// --- Function: .strchr ---
// attributes: thunk
char *strchr(const char *s, int c)
{
  return strchr(s, c);
}


// --- Function: .read ---
// attributes: thunk
ssize_t read(int fd, void *buf, size_t nbytes)
{
  return read(fd, buf, nbytes);
}


// --- Function: .fgets ---
// attributes: thunk
char *fgets(char *s, int n, FILE *stream)
{
  return fgets(s, n, stream);
}


// --- Function: .calloc ---
// attributes: thunk
void *calloc(size_t nmemb, size_t size)
{
  return calloc(nmemb, size);
}


// --- Function: .putc ---
// attributes: thunk
int putc(int c, FILE *stream)
{
  return putc(c, stream);
}


// --- Function: .memcpy ---
// attributes: thunk
void *memcpy(void *dest, const void *src, size_t n)
{
  return memcpy(dest, src, n);
}


// --- Function: .fflush ---
// attributes: thunk
int fflush(FILE *stream)
{
  return fflush(stream);
}


// --- Function: .__printf_chk ---
// attributes: thunk
__int64 __printf_chk()
{
  return _printf_chk();
}


// --- Function: .setvbuf ---
// attributes: thunk
int setvbuf(FILE *stream, char *buf, int modes, size_t n)
{
  return setvbuf(stream, buf, modes, n);
}


// --- Function: .fopen ---
// attributes: thunk
FILE *fopen(const char *filename, const char *modes)
{
  return fopen(filename, modes);
}


// --- Function: .perror ---
// attributes: thunk
void perror(const char *s)
{
  perror(s);
}


// --- Function: .exit ---
// attributes: thunk
void __noreturn exit(int status)
{
  exit(status);
}


// --- Function: .getrandom ---
// attributes: thunk
__int64 getrandom()
{
  return getrandom();
}


// --- Function: sub_12A0 ---
void __fastcall __noreturn sub_12A0(const char *a1)
{
  perror(a1);
  exit(1);
}


// --- Function: main ---
void __fastcall main(int a1, char **a2, char **a3)
{
  unsigned __int64 v3; // rbx
  __int64 v4; // rax
  int v5; // eax
  int v6; // eax
  __m128i si128; // xmm0
  char *v8; // rax
  unsigned __int64 v9; // rdx
  unsigned __int64 v10; // rdx
  FILE *v11; // rdi
  unsigned __int64 v12; // rax

  v3 = 0LL;
  setvbuf(stdin, 0LL, 2, 0LL);
  setvbuf(stdout, 0LL, 2, 0LL);
  while ( 1 )
  {
    while ( 1 )
    {
      v4 = getrandom();
      if ( v4 < 0 )
        break;
      v3 += v4;
      if ( v3 > 7 )
      {
        qword_5440 = 0x900000000LL;
        qword_5448 = qword_5428;
        qword_5428 = (__int64)&qword_5440;
        v5 = sub_22A0(0LL, "boot-log");
        if ( v5 >= 0 )
        {
          qword_7440[512 * (__int64)v5] = 0x474F4C544F4F42LL;
          v6 = sub_22A0(0LL, "cred");
          dword_5010 = v6;
          if ( v6 >= 0 )
          {
            si128 = _mm_load_si128((const __m128i *)&xmmword_3330);
            v8 = (char *)&qword_7440[512 * (__int64)v6];
            v9 = qword_5040 ^ 0xC0FFEE20240582LL ^ ((qword_5040 ^ 0xC0FFEE20240582uLL) >> 30);
            *(_QWORD *)v8 = 0x317644455243LL;
            strcpy(v8 + 40, "ring-reader");
            *((_QWORD *)v8 + 3) = 0LL;
            *(__m128i *)(v8 + 8) = si128;
            v10 = 0x94D049BB133111EBLL * (((0xBF58476D1CE4E5B9LL * v9) >> 27) ^ (0xBF58476D1CE4E5B9LL * v9));
            *((_QWORD *)v8 + 4) = (v10 >> 31) ^ v10;
            puts("pbuf-remap: tiny io_uring lab");
            puts("the kernel says your mapped pbuf ring is definitely gone.");
            while ( 1 )
            {
              puts("");
              puts("1. IORING_REGISTER_PBUF_RING");
              puts("2. mmap pbuf ring");
              puts("3. IORING_UNREGISTER_PBUF_RING");
              puts("4. io_uring_buf_ring_add");
              puts("5. inspect mapped ring entry");
              puts("6. create mm context");
              puts("7. vm alloc user page");
              puts("8. vm read");
              puts("9. vm write");
              puts("10. open flag");
              __printf_chk();
              v11 = stdout;
              fflush(stdout);
              v12 = sub_2210(v11, "> ");
              if ( v12 <= 0xA )
                break;
              puts("?");
            }
            __asm { jmp     rax }
          }
          JUMPOUT(0x12CALL);
        }
        JUMPOUT(0x12D6LL);
      }
    }
    if ( *__errno_location() != 4 )
      JUMPOUT(0x12E2LL);
  }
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


// --- Function: sub_20E0 ---
void *sub_20E0()
{
  return &unk_5018;
}


// --- Function: sub_2110 ---
__int64 sub_2110()
{
  return 0LL;
}


// --- Function: sub_2150 ---
void *sub_2150()
{
  void *result; // rax

  if ( !byte_5038 )
  {
    if ( &__cxa_finalize )
      _cxa_finalize(off_5008);
    result = sub_20E0();
    byte_5038 = 1;
  }
  return result;
}


// --- Function: sub_2190 ---
// attributes: thunk
__int64 sub_2190()
{
  return sub_2110();
}


// --- Function: sub_21A0 ---
void __fastcall sub_21A0(void *buf, size_t nbytes)
{
  size_t i; // rbx
  ssize_t v4; // rax

  for ( i = nbytes; i; i -= v4 )
  {
    while ( 1 )
    {
      v4 = read(0, buf, i);
      if ( v4 >= 0 )
        break;
      if ( *__errno_location() != 4 )
        sub_12A0("read");
    }
    if ( !v4 )
    {
      puts((const char *)&off_3000 + 4);
      exit(0);
    }
    buf = (char *)buf + v4;
  }
}


// --- Function: sub_2210 ---
__int64 sub_2210()
{
  __int64 v0; // rbx
  char buf[73]; // [rsp+Fh] [rbp-69h] BYREF
  unsigned __int64 v3; // [rsp+58h] [rbp-20h]

  v0 = 0LL;
  v3 = __readfsqword(0x28u);
  do
  {
    sub_21A0(buf, 1uLL);
    if ( buf[0] == 10 )
      break;
    buf[++v0] = buf[0];
  }
  while ( v0 != 63 );
  buf[v0 + 1] = 0;
  return __isoc23_strtoull();
}


// --- Function: sub_22A0 ---
__int64 __fastcall sub_22A0(int a1)
{
  __int64 v1; // rax
  int *v2; // r8
  int v3; // ecx
  __int64 **v4; // rsi
  unsigned int v5; // er8
  unsigned int v6; // edx
  __int64 *v7; // rax
  __int64 v8; // rdx
  _QWORD *v9; // rdx
  _QWORD *v10; // rsi
  void *v11; // rdi

  if ( a1 > 9 )
  {
LABEL_10:
    __printf_chk();
    return 0xFFFFFFFFLL;
  }
  else
  {
    v1 = a1;
    while ( 1 )
    {
      v2 = (int *)qword_53E0[v1];
      if ( v2 )
        break;
      if ( (int)++v1 > 9 )
        goto LABEL_10;
    }
    v3 = v1;
    qword_53E0[(int)v1] = *((_QWORD *)v2 + 1);
    v4 = (__int64 **)&qword_53E0[(int)v1];
    *((_QWORD *)v2 + 1) = 0LL;
    v5 = *v2;
    if ( a1 < (int)v1 )
    {
      do
      {
        --v3;
        --v4;
        v6 = v5 + (1 << v3);
        v7 = &qword_5440[2 * (int)v6];
        *(_DWORD *)v7 = v6;
        v8 = (__int64)*v4;
        *((_DWORD *)v7 + 1) = v3;
        *v4 = v7;
        v7[1] = v8;
      }
      while ( a1 != v3 );
    }
    v9 = &qword_7440[512 * (__int64)(int)v5];
    v10 = &qword_7440[512 * ((int)v5 + (__int64)(1 << a1))];
    do
    {
      v11 = v9;
      v9 += 512;
      memset(v11, 0, 0x1000uLL);
    }
    while ( v10 != v9 );
    return v5;
  }
}


// --- Function: sub_23B0 ---
int sub_23B0()
{
  unsigned __int64 v0; // rbx
  unsigned __int64 v1; // rbp
  __int64 v2; // rax
  size_t v3; // r12
  char *v4; // rax
  unsigned __int64 v5; // r14
  unsigned __int64 v7; // rax
  _BYTE *v8; // rax
  void *v9; // r13
  char *v10; // r15
  char v11; // si
  __int64 v12; // r15
  unsigned __int8 v13; // bl
  _BYTE *src; // [rsp+0h] [rbp-168h]
  unsigned __int64 v15; // [rsp+8h] [rbp-160h]
  char buf; // [rsp+1Fh] [rbp-149h] BYREF
  char v17[264]; // [rsp+20h] [rbp-148h] BYREF
  unsigned __int64 v18; // [rsp+128h] [rbp-40h]

  v18 = __readfsqword(0x28u);
  __printf_chk();
  v0 = sub_2210();
  __printf_chk();
  v1 = sub_2210();
  __printf_chk();
  v2 = sub_2210();
  if ( v0 > 3 )
    return puts("EINVAL");
  v3 = v2;
  v4 = (char *)&unk_5060 + 48 * v0;
  if ( !*v4 )
    return puts("EINVAL");
  if ( v3 > 0x100 )
    return puts("EINVAL");
  v5 = v1 & 0xFFF;
  if ( v5 + v3 > 0x1000 )
    return puts("EINVAL");
  if ( v1 > (unsigned __int64)&unk_1FFFFF )
    return puts("EFAULT");
  v7 = *((_QWORD *)v4 + 2) ^ qword_7440[512 * (__int64)*((int *)v4 + 1) + (v1 >> 12)];
  if ( (~(_BYTE)v7 & 5) != 0 )
    return puts("EFAULT");
  if ( (v7 & 2) == 0 )
    return puts("EFAULT");
  v15 = v7 >> 12;
  if ( (unsigned int)(v7 >> 12) > 0x1FF )
    return puts("EFAULT");
  __printf_chk();
  src = (_BYTE *)(2 * v3);
  v8 = calloc(2 * v3 + 2, 1uLL);
  v9 = v8;
  if ( !v8 )
    JUMPOUT(0x12BELL);
  v10 = v8;
  sub_21A0(v8, (size_t)src);
  if ( src )
  {
    while ( 1 )
    {
      v11 = *v10;
      if ( (unsigned __int8)(*v10 - 65) <= 5u )
      {
        v11 += 32;
        *v10 = v11;
      }
      if ( !strchr("0123456789abcdef", v11) )
        break;
      if ( ++v10 == &src[(_QWORD)v9] )
        goto LABEL_20;
    }
    puts("bad hex");
    free(v9);
  }
  else
  {
LABEL_20:
    v12 = 0LL;
    if ( v3 )
    {
      do
      {
        v13 = (unsigned __int8)strchr("0123456789abcdef", *((char *)v9 + 2 * v12));
        v17[v12] = ((unsigned __int8)strchr("0123456789abcdef", *((char *)v9 + 2 * v12 + 1))
                  - (unsigned __int8)"0123456789abcdef") | (16 * (v13 - (unsigned __int8)"0123456789abcdef"));
        ++v12;
      }
      while ( v3 != v12 );
    }
    free(v9);
    if ( read(0, &buf, 1uLL) == 1 )
    {
      while ( buf != 10 && read(0, &buf, 1uLL) == 1 )
        ;
    }
  }
  memcpy((char *)&qword_7440[512 * (__int64)(int)v15] + v5, v17, v3);
  return puts("ok");
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


