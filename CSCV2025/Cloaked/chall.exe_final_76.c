// --- Function: sub_140001000 ---
int sub_140001000()
{
  __int64 v1[2]; // [rsp+20h] [rbp-E0h] BYREF
  __int128 v2[2]; // [rsp+30h] [rbp-D0h] BYREF
  __int128 v3[2]; // [rsp+50h] [rbp-B0h] BYREF
  __int128 v4[2]; // [rsp+70h] [rbp-90h] BYREF
  __int128 v5[2]; // [rsp+90h] [rbp-70h] BYREF
  __int128 v6[2]; // [rsp+B0h] [rbp-50h] BYREF
  __int128 v7[2]; // [rsp+D0h] [rbp-30h] BYREF
  __int128 v8[2]; // [rsp+F0h] [rbp-10h] BYREF
  __int128 v9[2]; // [rsp+110h] [rbp+10h] BYREF
  __int128 v10[2]; // [rsp+130h] [rbp+30h] BYREF
  __int128 v11[2]; // [rsp+150h] [rbp+50h] BYREF
  __int128 v12[2]; // [rsp+170h] [rbp+70h] BYREF
  __int128 v13[2]; // [rsp+190h] [rbp+90h] BYREF
  char vars0; // [rsp+1B0h] [rbp+B0h] BYREF

  memset(v2, 0, sizeof(v2));
  sub_140006590(v2, "WSAStartup", 10i64);
  memset(v3, 0, sizeof(v3));
  sub_140006590(v3, "WSACleanup", 10i64);
  memset(v4, 0, sizeof(v4));
  sub_140006590(v4, "socket", 6i64);
  memset(v5, 0, sizeof(v5));
  sub_140006590(v5, "connect", 7i64);
  memset(v6, 0, sizeof(v6));
  sub_140006590(v6, "bind", 4i64);
  memset(v7, 0, sizeof(v7));
  sub_140006590(v7, "listen", 6i64);
  memset(v8, 0, sizeof(v8));
  sub_140006590(v8, "accept", 6i64);
  memset(v9, 0, sizeof(v9));
  sub_140006590(v9, "send", 4i64);
  memset(v10, 0, sizeof(v10));
  sub_140006590(v10, "recv", 4i64);
  memset(v11, 0, sizeof(v11));
  sub_140006590(v11, "closesocket", 11i64);
  memset(v12, 0, sizeof(v12));
  sub_140006590(v12, "inet_addr", 9i64);
  memset(v13, 0, sizeof(v13));
  sub_140006590(v13, "WSAHtons", 8i64);
  v1[0] = (__int64)v2;
  v1[1] = (__int64)&vars0;
  sub_140005CF0(&qword_140041E50, v1);
  `eh vector destructor iterator'(v2, 0x20ui64, 0xCui64, sub_140005E60);
  return atexit(sub_14002B350);
}


// --- Function: sub_140001250 ---
int sub_140001250()
{
  __int64 v1[2]; // [rsp+20h] [rbp-E0h] BYREF
  __int128 v2[2]; // [rsp+30h] [rbp-D0h] BYREF
  __int128 v3[2]; // [rsp+50h] [rbp-B0h] BYREF
  __int128 v4[2]; // [rsp+70h] [rbp-90h] BYREF
  __int128 v5[2]; // [rsp+90h] [rbp-70h] BYREF
  __int128 v6[2]; // [rsp+B0h] [rbp-50h] BYREF
  __int128 v7[2]; // [rsp+D0h] [rbp-30h] BYREF
  __int128 v8[2]; // [rsp+F0h] [rbp-10h] BYREF
  __int128 v9[2]; // [rsp+110h] [rbp+10h] BYREF
  __int128 v10[2]; // [rsp+130h] [rbp+30h] BYREF
  __int128 v11[2]; // [rsp+150h] [rbp+50h] BYREF
  __int128 v12[2]; // [rsp+170h] [rbp+70h] BYREF
  __int128 v13[2]; // [rsp+190h] [rbp+90h] BYREF
  __int128 v14[2]; // [rsp+1B0h] [rbp+B0h] BYREF
  __int128 v15[2]; // [rsp+1D0h] [rbp+D0h] BYREF
  __int128 v16[2]; // [rsp+1F0h] [rbp+F0h] BYREF
  __int128 v17[2]; // [rsp+210h] [rbp+110h] BYREF
  __int128 v18[2]; // [rsp+230h] [rbp+130h] BYREF
  __int128 v19[2]; // [rsp+250h] [rbp+150h] BYREF
  __int128 v20[2]; // [rsp+270h] [rbp+170h] BYREF
  __int128 v21[2]; // [rsp+290h] [rbp+190h] BYREF
  char vars0; // [rsp+2B0h] [rbp+1B0h] BYREF

  memset(v2, 0, sizeof(v2));
  sub_140006590(v2, "clReleaseMemObject", 18i64);
  memset(v3, 0, sizeof(v3));
  sub_140006590(v3, "clReleaseKernel", 15i64);
  memset(v4, 0, sizeof(v4));
  sub_140006590(v4, "clReleaseProgram", 16i64);
  memset(v5, 0, sizeof(v5));
  sub_140006590(v5, "clReleaseCommandQueue", 21i64);
  memset(v6, 0, sizeof(v6));
  sub_140006590(v6, "clReleaseContext", 16i64);
  memset(v7, 0, sizeof(v7));
  sub_140006590(v7, "clGetPlatformIDs", 16i64);
  memset(v8, 0, sizeof(v8));
  sub_140006590(v8, "clGetDeviceIDs", 14i64);
  memset(v9, 0, sizeof(v9));
  sub_140006590(v9, "clCreateContext", 15i64);
  memset(v10, 0, sizeof(v10));
  sub_140006590(v10, "clCreateCommandQueue", 20i64);
  memset(v11, 0, sizeof(v11));
  sub_140006590(v11, "clCreateProgramWithSource", 25i64);
  memset(v12, 0, sizeof(v12));
  sub_140006590(v12, "clBuildProgram", 14i64);
  memset(v13, 0, sizeof(v13));
  sub_140006590(v13, "clCreateKernel", 14i64);
  memset(v14, 0, sizeof(v14));
  sub_140006590(v14, "clCreateBuffer", 14i64);
  memset(v15, 0, sizeof(v15));
  sub_140006590(v15, "clSetKernelArg", 14i64);
  memset(v16, 0, sizeof(v16));
  sub_140006590(v16, "clEnqueueWriteBuffer", 20i64);
  memset(v17, 0, sizeof(v17));
  sub_140006590(v17, "clEnqueueReadBuffer", 19i64);
  memset(v18, 0, sizeof(v18));
  sub_140006590(v18, "clEnqueueNDRangeKernel", 22i64);
  memset(v19, 0, sizeof(v19));
  sub_140006590(v19, "clFinish", 8i64);
  memset(v20, 0, sizeof(v20));
  sub_140006590(v20, "clCreateProgramWithBinary", 25i64);
  memset(v21, 0, sizeof(v21));
  sub_140006590(v21, "clGetDeviceInfo", 15i64);
  v1[0] = (__int64)v2;
  v1[1] = (__int64)&vars0;
  sub_140005CF0(&qword_140041E68, v1);
  `eh vector destructor iterator'(v2, 0x20ui64, 0x14ui64, sub_140005E60);
  return atexit(sub_14002B360);
}


// --- Function: sub_140001610 ---
int sub_140001610()
{
  std::_Init_locks::_Init_locks((std::_Init_locks *)&unk_1400407B0);
  return atexit(sub_14002B36C);
}


// --- Function: sub_140001630 ---
int sub_140001630()
{
  return atexit(sub_14002B378);
}


// --- Function: sub_14000163C ---
int sub_14000163C()
{
  return atexit((void (__cdecl *)())std::`dynamic atexit destructor for 'classic_locale'');
}


// --- Function: sub_140001648 ---
int sub_140001648()
{
  sub_140007DCC(&qword_140040980, &qword_1400409F0, 0i64, 1i64);
  return atexit(sub_14002B410);
}


// --- Function: sub_140001678 ---
int sub_140001678()
{
  FILE *v0; // rbx

  v0 = _acrt_iob_func(2u);
  sub_140007E6C(&qword_1400409F0);
  qword_1400409F0 = (__int64)&std::filebuf::`vftable';
  sub_14000846C(&qword_1400409F0, v0, 0i64);
  return atexit(sub_14002B464);
}


// --- Function: sub_1400016C8 ---
__int64 sub_1400016C8()
{
  __int64 result; // rax

  qword_140040AD0 = (__int64)&qword_140040980;
  *(__int64 *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4) + 80) = qword_140040AC8;
  result = qword_140040980;
  *(_DWORD *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4) + 24) |= 2u;
  return result;
}


// --- Function: sub_140001700 ---
int sub_140001700()
{
  std::_Init_locks::_Init_locks((std::_Init_locks *)&unk_140040970);
  return atexit(sub_14002B470);
}


// --- Function: sub_140001720 ---
int sub_140001720()
{
  return atexit(unknown_libname_27);
}


// --- Function: sub_14000172C ---
int sub_14000172C()
{
  std::_Init_locks::_Init_locks((std::_Init_locks *)&unk_140040B00);
  return atexit(sub_14002B4BC);
}


// --- Function: sub_140001750 ---
void *sub_140001750()
{
  return &unk_140041E80;
}


// --- Function: sub_140001760 ---
__int64 sub_140001760(int a1, ...)
{
  unsigned int v2; // ebx
  _QWORD *v3; // rax
  va_list va; // [rsp+58h] [rbp+10h] BYREF

  va_start(va, a1);
  v2 = (unsigned int)_acrt_iob_func(1u);
  v3 = sub_140001750();
  return sub_140011ED4(*v3, v2, a1, 0, (__int64)va);
}


// --- Function: sub_1400017C0 ---
__int64 __fastcall sub_1400017C0(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  return a1;
}


// --- Function: sub_140001800 ---
const char *__fastcall sub_140001800(__int64 a1)
{
  const char *result; // rax

  result = "Unknown exception";
  if ( *(_QWORD *)(a1 + 8) )
    return *(const char **)(a1 + 8);
  return result;
}


// --- Function: sub_140001890 ---
_QWORD *__fastcall sub_140001890(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad array new length";
  *a1 = &std::bad_array_new_length::`vftable';
  return a1;
}


// --- Function: sub_1400018C0 ---
void __noreturn sub_1400018C0()
{
  _QWORD v0[5]; // [rsp+20h] [rbp-28h] BYREF

  sub_140001890(v0);
  sub_14000BCB8(v0, &_TI3_AVbad_array_new_length_std__);
  __debugbreak();
}


// --- Function: sub_1400018E0 ---
__int64 __fastcall sub_1400018E0(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::bad_array_new_length::`vftable';
  return a1;
}


// --- Function: sub_140001920 ---
__int64 __fastcall sub_140001920(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::bad_alloc::`vftable';
  return a1;
}


// --- Function: sub_140001980 ---
__int64 __fastcall sub_140001980(__int64 a1, __int64 *a2)
{
  __int64 v2; // r8
  __int64 v5; // [rsp+20h] [rbp-28h] BYREF
  char v6; // [rsp+28h] [rbp-20h]

  v2 = (__int64)a2;
  if ( (unsigned __int64)a2[3] > 0xF )
    v2 = *a2;
  v5 = v2;
  v6 = 1;
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(&v5);
  *(_QWORD *)a1 = &std::runtime_error::`vftable';
  return a1;
}


// --- Function: sub_1400019F0 ---
__int64 __fastcall sub_1400019F0(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::runtime_error::`vftable';
  return a1;
}


// --- Function: sub_140001A40 ---
bool __fastcall sub_140001A40(__int64 a1, unsigned int a2, __int64 a3)
{
  __int64 v4; // rax
  char v6[24]; // [rsp+20h] [rbp-18h] BYREF

  v4 = (*(__int64 (__fastcall **)(__int64, char *, _QWORD))(*(_QWORD *)a1 + 24i64))(a1, v6, a2);
  return *(_QWORD *)(*(_QWORD *)(v4 + 8) + 8i64) == *(_QWORD *)(*(_QWORD *)(a3 + 8) + 8i64)
      && *(_DWORD *)v4 == *(_DWORD *)a3;
}


// --- Function: sub_140001AA0 ---
__int64 __fastcall sub_140001AA0(__int64 a1, int a2)
{
  *(_DWORD *)a1 = a2;
  *(_QWORD *)(a1 + 8) = &off_140040218;
  return a1;
}


// --- Function: sub_140001AC0 ---
__int64 __fastcall sub_140001AC0(__int64 a1, __m128i *a2, __int64 a3)
{
  __int64 v5; // rax
  __int64 v6; // rdi
  __m128i v7; // xmm6
  unsigned __int64 v8; // rcx
  __int64 *v9; // rdx
  void *v10; // rcx
  __int128 *v11; // rax
  void *v12; // rcx
  __int128 v14; // [rsp+30h] [rbp-A8h] BYREF
  __int128 v15; // [rsp+40h] [rbp-98h]
  __int64 v16[3]; // [rsp+50h] [rbp-88h] BYREF
  unsigned __int64 v17; // [rsp+68h] [rbp-70h]
  char v18[32]; // [rsp+70h] [rbp-68h] BYREF
  __int64 v19; // [rsp+90h] [rbp-48h] BYREF
  char v20; // [rsp+98h] [rbp-40h]

  v19 = a1;
  v5 = sub_140005F20(v18, a3);
  v6 = v5;
  v19 = v5;
  v7 = *a2;
  if ( *(_QWORD *)(v5 + 16) )
    sub_140006800(v5, ": ", 2i64);
  v8 = _mm_srli_si128(v7, 8).m128i_u64[0];
  (*(void (__fastcall **)(unsigned __int64, __int64 *, _QWORD))(*(_QWORD *)v8 + 16i64))(
    v8,
    v16,
    (unsigned int)_mm_cvtsi128_si32(v7));
  v9 = v16;
  if ( v17 > 0xF )
    v9 = (__int64 *)v16[0];
  sub_140006800(v6, v9, v16[2]);
  if ( v17 > 0xF )
  {
    v10 = (void *)v16[0];
    if ( v17 + 1 >= 0x1000 )
    {
      v10 = *(void **)(v16[0] - 8);
      if ( (unsigned __int64)(v16[0] - (_QWORD)v10 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v10);
  }
  v14 = 0i64;
  v15 = 0i64;
  v14 = *(_OWORD *)v6;
  v15 = *(_OWORD *)(v6 + 16);
  *(_QWORD *)(v6 + 16) = 0i64;
  *(_QWORD *)(v6 + 24) = 15i64;
  *(_BYTE *)v6 = 0;
  v11 = &v14;
  if ( *((_QWORD *)&v15 + 1) > 0xFui64 )
    v11 = (__int128 *)v14;
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  v19 = (__int64)v11;
  v20 = 1;
  sub_14000BA80(&v19);
  *(_QWORD *)a1 = &std::runtime_error::`vftable';
  if ( *((_QWORD *)&v15 + 1) > 0xFui64 )
  {
    v12 = (void *)v14;
    if ( (unsigned __int64)(*((_QWORD *)&v15 + 1) + 1i64) >= 0x1000 )
    {
      v12 = *(void **)(v14 - 8);
      if ( (unsigned __int64)(v14 - (_QWORD)v12 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v12);
  }
  *(_QWORD *)a1 = &std::_System_error::`vftable';
  *(__m128i *)(a1 + 24) = v7;
  return a1;
}


// --- Function: sub_140001CD0 ---
char *__fastcall sub_140001CD0(char *lpMem, char a2)
{
  *(_QWORD *)lpMem = &std::exception::`vftable';
  sub_14000BB00(lpMem + 8);
  if ( (a2 & 1) != 0 )
    sub_140009D20(lpMem);
  return lpMem;
}


// --- Function: sub_140001D20 ---
__int64 __fastcall sub_140001D20(__int64 a1, __int64 a2)
{
  __int128 v4; // xmm0
  __int64 result; // rax

  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::_System_error::`vftable';
  v4 = *(_OWORD *)(a2 + 24);
  *(_QWORD *)a1 = &std::system_error::`vftable';
  result = a1;
  *(_OWORD *)(a1 + 24) = v4;
  return result;
}


// --- Function: sub_140001D80 ---
__int64 __fastcall sub_140001D80(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::_System_error::`vftable';
  result = a1;
  *(_OWORD *)(a1 + 24) = *(_OWORD *)(a2 + 24);
  return result;
}


// --- Function: sub_140001DD0 ---
const char *sub_140001DD0()
{
  return "iostream";
}


// --- Function: sub_140001DE0 ---
__int64 __fastcall sub_140001DE0(__int64 a1, __int64 a2, int a3)
{
  __int64 v4; // r8
  const char *v5; // rdx
  const char *v6; // rax

  if ( a3 == 1 )
  {
    v4 = 21i64;
    *(_OWORD *)a2 = 0i64;
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
    v5 = "iostream stream error";
  }
  else
  {
    v6 = std::_Syserror_map(a3);
    v4 = -1i64;
    *(_OWORD *)a2 = 0i64;
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
    do
      ++v4;
    while ( v6[v4] );
    v5 = v6;
  }
  sub_140006590(a2, v5, v4);
  return a2;
}


// --- Function: sub_140001E90 ---
_QWORD *__fastcall sub_140001E90(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad cast";
  *a1 = &std::bad_cast::`vftable';
  return a1;
}


// --- Function: sub_140001EC0 ---
void __noreturn sub_140001EC0()
{
  _QWORD v0[5]; // [rsp+20h] [rbp-28h] BYREF

  sub_140001E90(v0);
  sub_14000BCB8(v0, &_TI2_AVbad_cast_std__);
  __debugbreak();
}


// --- Function: sub_140001EE0 ---
__int64 __fastcall sub_140001EE0(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::bad_cast::`vftable';
  return a1;
}


// --- Function: sub_140001F20 ---
_QWORD *__fastcall sub_140001F20(_QWORD *a1, char a2)
{
  *a1 = &std::_Facet_base::`vftable';
  if ( (a2 & 1) != 0 )
    sub_140009D20(a1);
  return a1;
}


// --- Function: sub_140001FD0 ---
void __fastcall sub_140001FD0(std::_Lockit *this)
{
  void *v2; // rcx
  void *v3; // rcx
  void *v4; // rcx
  void *v5; // rcx
  void *v6; // rcx
  void *v7; // rcx

  std::_Locinfo::_Locinfo_dtor(this);
  v2 = (void *)*((_QWORD *)this + 11);
  if ( v2 )
    sub_140012D00(v2);
  *((_QWORD *)this + 11) = 0i64;
  v3 = (void *)*((_QWORD *)this + 9);
  if ( v3 )
    sub_140012D00(v3);
  *((_QWORD *)this + 9) = 0i64;
  v4 = (void *)*((_QWORD *)this + 7);
  if ( v4 )
    sub_140012D00(v4);
  *((_QWORD *)this + 7) = 0i64;
  v5 = (void *)*((_QWORD *)this + 5);
  if ( v5 )
    sub_140012D00(v5);
  *((_QWORD *)this + 5) = 0i64;
  v6 = (void *)*((_QWORD *)this + 3);
  if ( v6 )
    sub_140012D00(v6);
  *((_QWORD *)this + 3) = 0i64;
  v7 = (void *)*((_QWORD *)this + 1);
  if ( v7 )
    sub_140012D00(v7);
  *((_QWORD *)this + 1) = 0i64;
  std::_Lockit::~_Lockit(this);
}


// --- Function: sub_140002070 ---
void __fastcall sub_140002070(__int64 a1)
{
  _InterlockedIncrement((volatile signed __int32 *)(a1 + 8));
}


// --- Function: sub_140002090 ---
void __fastcall sub_140002090(__int64 a1)
{
  __int64 v1; // rcx
  void (__fastcall ***v2)(_QWORD, __int64); // rax

  v1 = *(_QWORD *)(a1 + 8);
  if ( v1 )
  {
    v2 = (void (__fastcall ***)(_QWORD, __int64))(*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v1 + 16i64))(v1);
    if ( v2 )
      (**v2)(v2, 1i64);
  }
}


// --- Function: sub_1400020D0 ---
__int64 __fastcall sub_1400020D0(_QWORD *a1, __int64 a2)
{
  _DWORD *v4; // rsi
  __int64 v5; // rcx
  const char *v6; // rbx
  _OWORD *v7; // rax
  char v9[8]; // [rsp+20h] [rbp-49h] BYREF
  LPVOID v10; // [rsp+28h] [rbp-41h]
  char v11; // [rsp+30h] [rbp-39h]
  LPVOID v12; // [rsp+38h] [rbp-31h]
  char v13; // [rsp+40h] [rbp-29h]
  LPVOID v14; // [rsp+48h] [rbp-21h]
  __int16 v15; // [rsp+50h] [rbp-19h]
  LPVOID v16; // [rsp+58h] [rbp-11h]
  __int16 v17; // [rsp+60h] [rbp-9h]
  LPVOID v18; // [rsp+68h] [rbp-1h]
  char v19; // [rsp+70h] [rbp+7h]
  LPVOID lpMem; // [rsp+78h] [rbp+Fh]
  char v21; // [rsp+80h] [rbp+17h]
  char v22[40]; // [rsp+88h] [rbp+1Fh] BYREF

  if ( a1 && !*a1 )
  {
    v4 = operator new(0x30ui64);
    v5 = *(_QWORD *)(a2 + 8);
    if ( v5 )
    {
      v6 = *(const char **)(v5 + 40);
      if ( !v6 )
        v6 = (const char *)(v5 + 48);
    }
    else
    {
      v6 = byte_140039420;
    }
    std::_Lockit::_Lockit((std::_Lockit *)v9, 0);
    v10 = 0i64;
    v11 = 0;
    v12 = 0i64;
    v13 = 0;
    v14 = 0i64;
    v15 = 0;
    v16 = 0i64;
    v17 = 0;
    v18 = 0i64;
    v19 = 0;
    lpMem = 0i64;
    v21 = 0;
    if ( !v6 )
      sub_1400076C0("bad locale name");
    std::_Locinfo::_Locinfo_ctor((struct std::_Locinfo *)v9, v6);
    v4[2] = 0;
    *(_QWORD *)v4 = &std::ctype<char>::`vftable';
    v7 = (_OWORD *)sub_1400094CC(v22);
    *((_OWORD *)v4 + 1) = *v7;
    *((_OWORD *)v4 + 2) = v7[1];
    *a1 = v4;
    std::_Locinfo::_Locinfo_dtor((struct std::_Locinfo *)v9);
    if ( lpMem )
      sub_140012D00(lpMem);
    lpMem = 0i64;
    if ( v18 )
      sub_140012D00(v18);
    v18 = 0i64;
    if ( v16 )
      sub_140012D00(v16);
    v16 = 0i64;
    if ( v14 )
      sub_140012D00(v14);
    v14 = 0i64;
    if ( v12 )
      sub_140012D00(v12);
    v12 = 0i64;
    if ( v10 )
      sub_140012D00(v10);
    v10 = 0i64;
    std::_Lockit::~_Lockit((std::_Lockit *)v9);
  }
  return 2i64;
}


// --- Function: sub_140002260 ---
__int64 __fastcall sub_140002260(__int64 a1, unsigned __int8 a2)
{
  return sub_140009594(a2, a1 + 16);
}


// --- Function: sub_140002270 ---
_BYTE *__fastcall sub_140002270(__int64 a1, _BYTE *a2, _BYTE *a3)
{
  _BYTE *v4; // rbx
  __int64 v5; // rdi

  v4 = a2;
  if ( a2 != a3 )
  {
    v5 = a1 + 16;
    do
    {
      *v4 = sub_140009594((unsigned __int8)*v4, v5);
      ++v4;
    }
    while ( v4 != a3 );
  }
  return v4;
}


// --- Function: sub_1400022C0 ---
__int64 __fastcall sub_1400022C0(__int64 a1, unsigned __int8 a2)
{
  return sub_1400096C4(a2, a1 + 16);
}


// --- Function: sub_1400022D0 ---
_BYTE *__fastcall sub_1400022D0(__int64 a1, _BYTE *a2, _BYTE *a3)
{
  _BYTE *v4; // rbx
  __int64 v5; // rdi

  v4 = a2;
  if ( a2 != a3 )
  {
    v5 = a1 + 16;
    do
    {
      *v4 = sub_1400096C4((unsigned __int8)*v4, v5);
      ++v4;
    }
    while ( v4 != a3 );
  }
  return v4;
}


// --- Function: sub_140002320 ---
__int64 __fastcall sub_140002320(__int64 a1, unsigned __int8 a2)
{
  return a2;
}


// --- Function: sub_1400023E0 ---
_QWORD *__fastcall sub_1400023E0(_QWORD *a1, __int64 a2, __m128i *a3)
{
  __m128i v4; // xmm6
  __int64 v5; // r8
  void *v6; // rcx
  __m128i v8; // [rsp+30h] [rbp-48h] BYREF
  __int128 v9; // [rsp+40h] [rbp-38h] BYREF
  __int128 v10; // [rsp+50h] [rbp-28h]

  v8.m128i_i64[0] = (__int64)a1;
  v4 = *a3;
  v9 = 0i64;
  v10 = 0i64;
  v5 = -1i64;
  do
    ++v5;
  while ( *(_BYTE *)(a2 + v5) );
  sub_140006590(&v9, a2, v5);
  v8 = v4;
  sub_140001AC0((__int64)a1, &v8, (__int64)&v9);
  if ( *((_QWORD *)&v10 + 1) > 0xFui64 )
  {
    v6 = (void *)v9;
    if ( (unsigned __int64)(*((_QWORD *)&v10 + 1) + 1i64) >= 0x1000 )
    {
      v6 = *(void **)(v9 - 8);
      if ( (unsigned __int64)(v9 - (_QWORD)v6 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v6);
  }
  *a1 = &std::ios_base::failure::`vftable';
  return a1;
}


// --- Function: sub_1400024B0 ---
__int64 __fastcall sub_1400024B0(__int64 a1, __int64 a2)
{
  __int128 v4; // xmm0
  __int64 result; // rax

  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::_System_error::`vftable';
  v4 = *(_OWORD *)(a2 + 24);
  *(_QWORD *)a1 = &std::ios_base::failure::`vftable';
  result = a1;
  *(_OWORD *)(a1 + 24) = v4;
  return result;
}


// --- Function: sub_140002510 ---
__int64 __fastcall sub_140002510(_QWORD *a1)
{
  _DWORD *v2; // rax
  _DWORD *v3; // rdi
  __int64 result; // rax
  _QWORD *v5; // [rsp+20h] [rbp-18h] BYREF

  v2 = (_DWORD *)sub_140012138();
  v3 = v2;
  if ( a1[3] > 0xFui64 )
    a1 = (_QWORD *)*a1;
  *v2 = 0;
  result = sub_140012C4C(a1, &v5, 10i64);
  if ( a1 == v5 )
    sub_140007654("invalid stoi argument");
  if ( *v3 == 34 )
    sub_14000769C("stoi argument out of range");
  return result;
}


// --- Function: sub_1400025A0 ---
__int64 __fastcall sub_1400025A0(__int64 a1)
{
  sub_140005300();
  return a1;
}


// --- Function: sub_1400025C0 ---
void __fastcall sub_1400025C0(int a1, __int64 a2)
{
  unsigned __int64 v3; // rdx
  void *v4; // rcx
  __int64 v5; // rbx
  __int64 v6; // rax
  __int64 v7; // rax
  __int64 *v8; // rax
  char v9[24]; // [rsp+38h] [rbp-A0h] BYREF
  char v10[32]; // [rsp+50h] [rbp-88h] BYREF
  char v11[32]; // [rsp+70h] [rbp-68h] BYREF
  char v12[32]; // [rsp+90h] [rbp-48h] BYREF
  char v13[40]; // [rsp+B0h] [rbp-28h] BYREF

  if ( a1 )
  {
    v5 = sub_1400025A0((__int64)v10);
    v6 = sub_1400054F0(v11, a2, " (Load error ");
    v7 = sub_1400056D0(v12, v6, v5);
    v8 = (__int64 *)sub_140005670(v13, v7);
    sub_140001980((__int64)v9, v8);
    sub_14000BCB8(v9, &_TI2_AVruntime_error_std__);
    goto LABEL_9;
  }
  v3 = *(_QWORD *)(a2 + 24);
  if ( v3 > 0xF )
  {
    v4 = *(void **)a2;
    if ( v3 + 1 < 0x1000 )
    {
LABEL_6:
      sub_140009D20(v4);
      goto LABEL_7;
    }
    if ( (unsigned __int64)v4 - *((_QWORD *)v4 - 1) - 8 <= 0x1F )
    {
      v4 = (void *)*((_QWORD *)v4 - 1);
      goto LABEL_6;
    }
LABEL_9:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
LABEL_7:
  *(_QWORD *)(a2 + 16) = 0i64;
  *(_QWORD *)(a2 + 24) = 15i64;
  *(_BYTE *)a2 = 0;
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  __int64 v4; // r8
  unsigned int v5; // eax
  char v6; // r15
  __m128 v7; // xmm6
  __int64 v8; // r8
  __int64 v9; // rcx
  HMODULE LibraryA; // rsi
  __int64 v11; // rax
  int v12; // edi
  __int64 v13; // rdx
  __int64 v14; // rcx
  FARPROC *v15; // rbx
  const CHAR *v16; // rax
  void (__fastcall *v17)(_QWORD, LPVOID, unsigned int *); // r13
  char *v18; // rdi
  unsigned int v19; // er12
  void (__fastcall *v20)(_QWORD, __int64, __int64, char *, _QWORD); // r15
  char *v21; // rdi
  void (__fastcall *v22)(_QWORD, __int64, _QWORD, LPVOID, _QWORD); // rbx
  char *v23; // rsi
  unsigned int i; // edi
  char *v25; // rbx
  __int64 v26; // r8
  __int64 v27; // r8
  char *v28; // rax
  __int64 v29; // rcx
  HMODULE v30; // r15
  __int64 v31; // rbx
  __int64 v32; // rdx
  unsigned __int8 v33; // al
  char *v34; // rax
  void *v35; // rcx
  __m128i si128; // xmm6
  void *v37; // rcx
  void *v38; // rcx
  int v40; // esi
  __int64 v41; // rdx
  __int64 v42; // rbx
  FARPROC *v43; // rdi
  const CHAR *v44; // rdx
  __int64 v45; // rdi
  __int64 v46; // rsi
  __int64 v47; // r15
  unsigned __int64 v48; // r13
  _QWORD *v49; // rbx
  size_t v50; // rax
  void *v51; // rax
  size_t v52; // rcx
  __int64 v53; // rcx
  LPVOID *v54; // rdx
  void *v55; // rcx
  __int64 v56; // rax
  __int64 v57; // r12
  _QWORD *v58; // rdi
  __int64 v59; // rsi
  __int64 v60; // r15
  unsigned __int64 v61; // r13
  _QWORD *v62; // rbx
  size_t v63; // rax
  void *v64; // rax
  size_t v65; // rcx
  __int64 v66; // rcx
  LPVOID *v67; // rdx
  void *v68; // rcx
  __int64 v69; // rax
  __int64 v70; // rcx
  unsigned int v71; // ecx
  __m128i v72; // xmm6
  __m128i v73; // xmm6
  unsigned int *v74; // rax
  unsigned int v75; // edx
  _BYTE *v76; // rax
  _QWORD *v77; // rdi
  __int64 v78; // rsi
  __int64 v79; // r15
  unsigned __int64 v80; // r13
  _QWORD *v81; // rbx
  size_t v82; // rax
  void *v83; // rax
  size_t v84; // rcx
  __int64 v85; // rcx
  LPVOID *v86; // rdx
  void *v87; // rcx
  __int64 *v88; // rdx
  _QWORD *v89; // rdi
  __int64 v90; // rsi
  __int64 v91; // r15
  unsigned __int64 v92; // r13
  _QWORD *v93; // rbx
  size_t v94; // rax
  void *v95; // rax
  size_t v96; // rcx
  __int64 v97; // rcx
  LPVOID *v98; // rdx
  void *v99; // rcx
  void *v100; // rdi
  void *v101; // rcx
  unsigned __int64 v102; // rbx
  int v103; // eax
  char *v104; // rdi
  char *v105; // r15
  __int64 v106; // r8
  unsigned __int64 v107; // rsi
  _QWORD *v108; // r12
  void *v109; // rax
  __int64 v110; // rax
  char *v111; // rsi
  int v112; // er9
  __int64 v113; // r10
  __int64 v114; // rdx
  __int64 v115; // r8
  __int64 *v116; // rdi
  __int64 v117; // r15
  int v118; // er13
  __int64 *v119; // rax
  __int64 v120; // rdi
  _DWORD *v121; // rsi
  size_t v122; // rdi
  char *v123; // r13
  void *v124; // rax
  void *v125; // rcx
  _QWORD *v126; // rax
  _QWORD *v127; // rdx
  __int64 v128; // r8
  __int64 v129; // rax
  unsigned __int64 v130; // rdi
  __int128 *v131; // r12
  size_t v132; // rax
  void *v133; // rax
  size_t v134; // rcx
  _QWORD *v135; // rdx
  __int64 v136; // r8
  __int64 v137; // rax
  unsigned __int64 v138; // rdi
  __int128 *v139; // r12
  size_t v140; // rax
  void *v141; // rax
  size_t v142; // rcx
  __int64 (__fastcall *v143)(__int64, const char *, unsigned int *); // r12
  __int64 *v144; // r8
  __int64 v145; // rcx
  size_t v146; // r12
  __int64 *v147; // rdi
  __int64 *v148; // r9
  __int64 v149; // rcx
  void (__fastcall *v150)(__int64, __int64, __int64, __int64 *); // rsi
  __int64 v151; // r15
  __int64 (__fastcall *v152)(__int64, __int64, __int64, void *, unsigned int *); // r13
  __int64 v153; // r13
  __int64 v154; // rsi
  unsigned int v155; // ecx
  __int64 v156; // rax
  unsigned int v157; // edx
  _BYTE *v158; // rax
  __int64 (__fastcall *v159)(__int64, int *); // rdi
  __int64 v160; // r8
  __int64 v161; // rdx
  unsigned int v162; // er9
  unsigned int v163; // ecx
  _BYTE *v164; // rax
  __int64 (__fastcall *v165)(_QWORD, __int64, __int64, __int64); // rax
  __int64 v166; // rdi
  void (__fastcall *v167)(__int64); // rdi
  void (__fastcall *v168)(__int64); // rdi
  void *v169; // rcx
  void *v170; // rcx
  void *v171; // rcx
  void *v172; // rcx
  _BYTE *v173; // rcx
  void *v174; // rcx
  void *v175; // rcx
  void *v176; // rcx
  __m128i v177; // xmm6
  void *v178; // rcx
  __int64 *v179; // rax
  char *v180; // rax
  char *v181; // rax
  void *v182; // rcx
  void *v183; // r13
  void *v184; // rcx
  __m128i v185; // xmm6
  void *v186; // rcx
  void *v187; // rcx
  _QWORD *v188; // rsi
  __int64 v189; // r13
  __int64 v190; // r15
  _QWORD *v191; // rdi
  size_t v192; // rax
  void *v193; // rax
  size_t v194; // rcx
  __int64 v195; // rcx
  LPVOID *v196; // rdx
  void *v197; // rcx
  int v198; // [rsp+54h] [rbp-55B4h]
  int v199; // [rsp+54h] [rbp-55B4h]
  __int64 v200; // [rsp+58h] [rbp-55B0h]
  __int64 v201; // [rsp+58h] [rbp-55B0h]
  __int64 v202; // [rsp+58h] [rbp-55B0h]
  char v203; // [rsp+60h] [rbp-55A8h]
  __int64 v204; // [rsp+68h] [rbp-55A0h]
  __int64 v205; // [rsp+68h] [rbp-55A0h]
  __int64 v206; // [rsp+68h] [rbp-55A0h]
  __int64 v207; // [rsp+70h] [rbp-5598h]
  __int64 v208; // [rsp+70h] [rbp-5598h]
  __int64 *v209; // [rsp+70h] [rbp-5598h]
  int v210; // [rsp+78h] [rbp-5590h]
  unsigned int j; // [rsp+7Ch] [rbp-558Ch]
  __int64 v212; // [rsp+80h] [rbp-5588h]
  _QWORD *v213; // [rsp+88h] [rbp-5580h]
  __int128 v214; // [rsp+90h] [rbp-5578h] BYREF
  __int64 v215; // [rsp+A0h] [rbp-5568h]
  unsigned __int64 v216; // [rsp+A8h] [rbp-5560h]
  __int128 v217; // [rsp+B0h] [rbp-5558h] BYREF
  __int64 v218; // [rsp+C0h] [rbp-5548h]
  int v219; // [rsp+C8h] [rbp-5540h]
  __int64 v220; // [rsp+D0h] [rbp-5538h]
  __int64 v221; // [rsp+D8h] [rbp-5530h]
  __int64 *v222; // [rsp+E0h] [rbp-5528h]
  __int128 v223; // [rsp+E8h] [rbp-5520h]
  char *v224; // [rsp+F8h] [rbp-5510h]
  __int128 v225; // [rsp+100h] [rbp-5508h]
  char *v226; // [rsp+110h] [rbp-54F8h]
  __int128 v227; // [rsp+118h] [rbp-54F0h]
  __int64 *v228; // [rsp+128h] [rbp-54E0h]
  __int128 v229; // [rsp+130h] [rbp-54D8h] BYREF
  __int64 v230; // [rsp+140h] [rbp-54C8h]
  __int128 v231; // [rsp+148h] [rbp-54C0h] BYREF
  __int64 v232; // [rsp+158h] [rbp-54B0h]
  void *v233; // [rsp+160h] [rbp-54A8h]
  __int64 *v234; // [rsp+168h] [rbp-54A0h]
  __m128i v235; // [rsp+170h] [rbp-5498h] BYREF
  __m128i v236; // [rsp+190h] [rbp-5478h]
  unsigned int v237; // [rsp+1A0h] [rbp-5468h] BYREF
  unsigned int v238; // [rsp+1A4h] [rbp-5464h] BYREF
  unsigned int v239; // [rsp+1A8h] [rbp-5460h] BYREF
  void (__fastcall *v240)(__int64); // [rsp+1B0h] [rbp-5458h] BYREF
  void (__fastcall *v241)(__int64); // [rsp+1B8h] [rbp-5450h]
  void (__fastcall *v242)(__int64); // [rsp+1C0h] [rbp-5448h]
  void (__fastcall *v243)(__int64); // [rsp+1C8h] [rbp-5440h]
  void (__fastcall *v244)(__int64); // [rsp+1D0h] [rbp-5438h]
  void (__fastcall *v245)(_QWORD, LPVOID, unsigned int *); // [rsp+1D8h] [rbp-5430h]
  void (__fastcall *v246)(_QWORD, __int64, _QWORD, LPVOID, _QWORD); // [rsp+1E0h] [rbp-5428h]
  __int64 (__fastcall *v247)(_QWORD, __int64, __int64 *, _QWORD, _QWORD, unsigned int *); // [rsp+1E8h] [rbp-5420h]
  __int64 (__fastcall *v248)(__int64, __int64, _QWORD, unsigned int *); // [rsp+1F0h] [rbp-5418h]
  __int64 (__fastcall *v249)(__int64, __int64, __int64 *, _QWORD, _QWORD, _QWORD); // [rsp+200h] [rbp-5408h]
  __int64 (__fastcall *v250)(__int64, const char *, unsigned int *); // [rsp+208h] [rbp-5400h]
  __int64 (__fastcall *v251)(__int64, __int64, unsigned __int64, __int64 *, unsigned int *); // [rsp+210h] [rbp-53F8h]
  void (__fastcall *v252)(__int64, __int64, __int64, __int64 *); // [rsp+218h] [rbp-53F0h]
  void (__fastcall *v253)(__int64, __int64, __int64, _QWORD, size_t, __int64 *, _DWORD, _QWORD, _QWORD); // [rsp+228h] [rbp-53E0h]
  void (__fastcall *v254)(__int64, __int64, __int64, _QWORD, unsigned __int64 *, _QWORD, _DWORD, _QWORD, _QWORD); // [rsp+230h] [rbp-53D8h]
  void (__fastcall *v255)(__int64); // [rsp+238h] [rbp-53D0h]
  __int64 (__fastcall *v256)(__int64, __int64, __int64 *, __int64 *, __int64 *, int *, unsigned int *); // [rsp+240h] [rbp-53C8h]
  void (__fastcall *v257)(_QWORD, __int64, __int64, char *, _QWORD); // [rsp+248h] [rbp-53C0h]
  unsigned int (__fastcall *v258)(__int64, char *); // [rsp+250h] [rbp-53B8h] BYREF
  void (*v259)(void); // [rsp+258h] [rbp-53B0h]
  __int64 (__fastcall *v260)(__int64, __int64, __int64); // [rsp+260h] [rbp-53A8h]
  unsigned int (__fastcall *v261)(__int64, __int16 *, __int64); // [rsp+268h] [rbp-53A0h]
  unsigned int (__fastcall *v262)(__int64, __int64 *, _QWORD, _QWORD); // [rsp+288h] [rbp-5380h]
  __int64 (__fastcall *v263)(__int64, char *, __int64, _QWORD); // [rsp+290h] [rbp-5378h]
  void (__fastcall *v264)(__int64); // [rsp+298h] [rbp-5370h]
  __int64 (__fastcall *v265)(void *); // [rsp+2A0h] [rbp-5368h]
  unsigned int (__fastcall *v266)(__int64, __int64, __int16 *); // [rsp+2A8h] [rbp-5360h]
  LPVOID lpMem[2]; // [rsp+2B0h] [rbp-5358h] BYREF
  __int128 v268; // [rsp+2C0h] [rbp-5348h]
  __int64 v269[2]; // [rsp+2D0h] [rbp-5338h] BYREF
  __m128i v270; // [rsp+2E0h] [rbp-5328h]
  __int16 v271; // [rsp+2F0h] [rbp-5318h] BYREF
  __int64 v272[2]; // [rsp+2F8h] [rbp-5310h] BYREF
  __m128i v273; // [rsp+308h] [rbp-5300h]
  LPVOID v274[2]; // [rsp+318h] [rbp-52F0h] BYREF
  __int64 v275; // [rsp+328h] [rbp-52E0h]
  __int64 v276[2]; // [rsp+330h] [rbp-52D8h] BYREF
  unsigned __int64 v277; // [rsp+340h] [rbp-52C8h]
  unsigned __int64 v278; // [rsp+348h] [rbp-52C0h]
  unsigned int v279; // [rsp+350h] [rbp-52B8h] BYREF
  int v280; // [rsp+354h] [rbp-52B4h] BYREF
  __int64 v281; // [rsp+358h] [rbp-52B0h] BYREF
  __int64 v282; // [rsp+360h] [rbp-52A8h] BYREF
  unsigned __int64 v283; // [rsp+368h] [rbp-52A0h] BYREF
  __int64 v284; // [rsp+370h] [rbp-5298h] BYREF
  __int64 v285; // [rsp+378h] [rbp-5290h] BYREF
  __int64 v286; // [rsp+380h] [rbp-5288h] BYREF
  int v287; // [rsp+388h] [rbp-5280h] BYREF
  int v288; // [rsp+38Ch] [rbp-527Ch] BYREF
  __int64 v289; // [rsp+390h] [rbp-5278h] BYREF
  __int64 v290; // [rsp+398h] [rbp-5270h] BYREF
  __int64 v291; // [rsp+3A0h] [rbp-5268h] BYREF
  unsigned __int64 v292; // [rsp+3A8h] [rbp-5260h] BYREF
  __int64 v293; // [rsp+3B0h] [rbp-5258h] BYREF
  __int64 v294; // [rsp+3B8h] [rbp-5250h] BYREF
  __int16 v295[2]; // [rsp+3C0h] [rbp-5248h] BYREF
  int v296; // [rsp+3C4h] [rbp-5244h]
  char v297[416]; // [rsp+3D0h] [rbp-5238h] BYREF
  __int64 v298; // [rsp+570h] [rbp-5098h] BYREF
  int v299; // [rsp+578h] [rbp-5090h] BYREF
  int v300; // [rsp+57Ch] [rbp-508Ch]
  int v301; // [rsp+580h] [rbp-5088h]
  char v302; // [rsp+584h] [rbp-5084h]
  int v303; // [rsp+588h] [rbp-5080h] BYREF
  int v304; // [rsp+58Ch] [rbp-507Ch]
  int v305; // [rsp+590h] [rbp-5078h]
  char v306; // [rsp+594h] [rbp-5074h]
  char v307[256]; // [rsp+5A0h] [rbp-5068h] BYREF
  char v308[256]; // [rsp+6A0h] [rbp-4F68h] BYREF
  char v309[20000]; // [rsp+7A0h] [rbp-4E68h] BYREF

  v198 = 0;
  if ( argc < 3 )
    return 0;
  sub_140005EE0(v276, argv[1], envp);
  sub_140005EE0(v272, argv[2], v4);
  v5 = sub_140002510(v272);
  v6 = v5;
  v203 = v5;
  v7 = (__m128)_mm_shuffle_epi32(_mm_cvtsi32_si128(v5), 0);
  sub_140005EE0(v269, byte_140039420, v8);
  aE[0] ^= v6;
  byte_140040209 ^= v6;
  byte_14004020A ^= v6;
  byte_14004020B ^= v6;
  byte_14004020C ^= v6;
  byte_14004020D ^= v6;
  byte_14004020E ^= v6;
  byte_14004020F ^= v6;
  byte_140040210 ^= v6;
  byte_140040211 ^= v6;
  byte_140040212 ^= v6;
  LibraryA = LoadLibraryA(aE);
  if ( !LibraryA )
  {
    v11 = sub_1400056F0(v9, "Unable to load dll\n");
    sub_140005A00(v11);
    sub_140005E60(v269);
LABEL_396:
    sub_140005E60(v272);
    sub_140005E60(v276);
    return -1;
  }
  v12 = 0;
  v13 = qword_140041E68;
  if ( (qword_140041E70 - qword_140041E68) >> 5 )
  {
    v14 = 0i64;
    v15 = (FARPROC *)&v240;
    do
    {
      v16 = (const CHAR *)sub_140005E50(v13 + 32 * v14);
      *v15 = GetProcAddress(LibraryA, v16);
      ++v12;
      ++v15;
      v14 = v12;
      v13 = qword_140041E68;
    }
    while ( v12 < (unsigned __int64)((qword_140041E70 - qword_140041E68) >> 5) );
  }
  v281 = 0i64;
  v17 = (void (__fastcall *)(_QWORD, LPVOID, unsigned int *))v245;
  v245(0i64, 0i64, &v238);
  sub_140005240(v274);
  sub_140005C20(v274, v238);
  v18 = (char *)v274[0];
  v17(v238, v274[0], 0i64);
  v19 = 0;
  if ( v238 )
  {
    v20 = v257;
    do
    {
      v21 = &v18[8 * v19];
      v22 = v246;
      v246(*(_QWORD *)v21, 0xFFFFFFFFi64, 0i64, 0i64, &v237);
      sub_140005240(lpMem);
      sub_140005C20(lpMem, v237);
      v23 = (char *)lpMem[0];
      v22(*(_QWORD *)v21, 0xFFFFFFFFi64, v237, lpMem[0], 0i64);
      for ( i = 0; i < v237; ++i )
      {
        v25 = &v23[8 * i];
        v20(*(_QWORD *)v25, 4140i64, 256i64, v307, 0i64);
        v20(*(_QWORD *)v25, 4139i64, 256i64, v308, 0i64);
        v26 = -1i64;
        do
          ++v26;
        while ( v307[v26] );
        sub_140006800(v269, v307, v26);
        sub_140006800(v269, "::", 2i64);
        v27 = -1i64;
        do
          ++v27;
        while ( v308[v27] );
        sub_140006800(v269, v308, v27);
      }
      if ( v23 )
      {
        v28 = v23;
        if ( (((_QWORD)v268 - (_QWORD)v23) & 0xFFFFFFFFFFFFFFF8ui64) >= 0x1000 )
        {
          v23 = (char *)*((_QWORD *)v23 - 1);
          if ( (unsigned __int64)(v28 - v23 - 8) > 0x1F )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        }
        sub_140009D20(v23);
      }
      ++v19;
      v18 = (char *)v274[0];
    }
    while ( v19 < v238 );
    v6 = v203;
  }
  asc_14003FC80[0] ^= v6;
  byte_14003FC81 ^= v6;
  byte_14003FC82 ^= v6;
  byte_14003FC83 ^= v6;
  byte_14003FC84 ^= v6;
  byte_14003FC85 ^= v6;
  byte_14003FC86 ^= v6;
  byte_14003FC87 ^= v6;
  byte_14003FC88 ^= v6;
  byte_14003FC89 ^= v6;
  byte_14003FC8A ^= v6;
  v30 = LoadLibraryA(asc_14003FC80);
  if ( !v30 )
  {
    v31 = sub_1400056F0(v29, "Unable to load dll\n");
    LOBYTE(v32) = 10;
    v33 = sub_140006DB0(v31 + *(int *)(*(_QWORD *)v31 + 4i64), v32);
    sub_140006BF0(v31, v33);
    sub_140006A90(v31);
LABEL_23:
    if ( !v18 )
    {
LABEL_27:
      if ( v270.m128i_i64[1] <= 0xFui64 )
      {
LABEL_31:
        si128 = _mm_load_si128((const __m128i *)&xmmword_1400397F0);
        LOBYTE(v269[0]) = 0;
        v270 = si128;
        if ( v273.m128i_i64[1] <= 0xFui64 )
        {
LABEL_35:
          v273 = si128;
          LOBYTE(v272[0]) = 0;
LABEL_36:
          if ( v278 <= 0xF )
            return -1;
          v38 = (void *)v276[0];
          if ( v278 + 1 < 0x1000 )
            goto LABEL_39;
          v38 = *(void **)(v276[0] - 8);
          if ( (unsigned __int64)(v276[0] - (_QWORD)v38 - 8) <= 0x1F )
            goto LABEL_39;
LABEL_437:
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        }
        v37 = (void *)v272[0];
        if ( (unsigned __int64)(v273.m128i_i64[1] + 1) < 0x1000
          || (v37 = *(void **)(v272[0] - 8), (unsigned __int64)(v272[0] - (_QWORD)v37 - 8) <= 0x1F) )
        {
          sub_140009D20(v37);
          goto LABEL_35;
        }
LABEL_436:
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      v35 = (void *)v269[0];
      if ( (unsigned __int64)(v270.m128i_i64[1] + 1) < 0x1000
        || (v35 = *(void **)(v269[0] - 8), (unsigned __int64)(v269[0] - (_QWORD)v35 - 8) <= 0x1F) )
      {
        sub_140009D20(v35);
        goto LABEL_31;
      }
LABEL_435:
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    v34 = v18;
    if ( ((v275 - (_QWORD)v18) & 0xFFFFFFFFFFFFFFF8ui64) < 0x1000
      || (v18 = (char *)*((_QWORD *)v18 - 1), (unsigned __int64)(v34 - v18 - 8) <= 0x1F) )
    {
      sub_140009D20(v18);
      goto LABEL_27;
    }
LABEL_434:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  v40 = 0;
  v41 = qword_140041E50;
  if ( (qword_140041E58 - qword_140041E50) >> 5 )
  {
    v42 = 0i64;
    v43 = (FARPROC *)&v258;
    do
    {
      v44 = (const CHAR *)(v42 + v41);
      if ( *((_QWORD *)v44 + 3) > 0xFui64 )
        v44 = *(const CHAR **)v44;
      *v43 = GetProcAddress(v30, v44);
      ++v40;
      v42 += 32i64;
      ++v43;
      v41 = qword_140041E50;
    }
    while ( v40 < (unsigned __int64)((qword_140041E58 - qword_140041E50) >> 5) );
  }
  if ( v258(514i64, v297) )
  {
    v45 = qword_140041E50;
    v46 = *(_QWORD *)(qword_140041E50 + 16);
    if ( (unsigned __int64)(0x7FFFFFFFFFFFFFFFi64 - v46) < 8 )
      unknown_libname_3();
    if ( *(_QWORD *)(qword_140041E50 + 24) > 0xFui64 )
      v45 = *(_QWORD *)qword_140041E50;
    *(_OWORD *)lpMem = 0i64;
    v268 = 0i64;
    v47 = v46 + 8;
    v48 = 15i64;
    v49 = lpMem;
    if ( (unsigned __int64)(v46 + 8) <= 0xF )
      goto LABEL_64;
    v48 = v47 | 0xF;
    if ( (v47 | 0xFui64) > 0x7FFFFFFFFFFFFFFFi64 )
    {
      v48 = 0x7FFFFFFFFFFFFFFFi64;
      v50 = 0x8000000000000027ui64;
LABEL_53:
      v51 = operator new(v50);
      if ( !v51 )
        goto LABEL_401;
      v49 = (_QWORD *)(((unsigned __int64)v51 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
      *(v49 - 1) = v51;
      goto LABEL_63;
    }
    if ( v48 < 0x16 )
      v48 = 22i64;
    v52 = v48 + 1;
    if ( v48 == -1i64 )
    {
      v49 = 0i64;
    }
    else
    {
      if ( v52 >= 0x1000 )
      {
        v50 = v48 + 40;
        if ( v48 + 40 <= v48 + 1 )
          sub_1400018C0();
        goto LABEL_53;
      }
      v49 = operator new(v52);
    }
LABEL_63:
    lpMem[0] = v49;
LABEL_64:
    *(_QWORD *)&v268 = v46 + 8;
    *((_QWORD *)&v268 + 1) = v48;
    sub_140029770(v49, v45, v46);
    *(_QWORD *)((char *)v49 + v46) = 0xA64656C69616620i64;
    *((_BYTE *)v49 + v47) = 0;
    v54 = lpMem;
    if ( *((_QWORD *)&v268 + 1) > 0xFui64 )
      v54 = (LPVOID *)lpMem[0];
    sub_140006050(v53, v54, v268);
    if ( *((_QWORD *)&v268 + 1) <= 0xFui64 )
      goto LABEL_70;
    v55 = lpMem[0];
    if ( (unsigned __int64)(*((_QWORD *)&v268 + 1) + 1i64) < 0x1000
      || (v55 = (void *)*((_QWORD *)lpMem[0] - 1), (unsigned __int64)(lpMem[0] - v55 - 8) <= 0x1F) )
    {
      sub_140009D20(v55);
LABEL_70:
      v18 = (char *)v274[0];
      goto LABEL_23;
    }
LABEL_401:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  v56 = v260(2i64, 1i64, 6i64);
  v57 = v56;
  if ( v56 == -1 )
  {
    v58 = (_QWORD *)(qword_140041E50 + 64);
    v59 = *(_QWORD *)(qword_140041E50 + 80);
    if ( (unsigned __int64)(0x7FFFFFFFFFFFFFFFi64 - v59) < 0x11 )
      unknown_libname_3();
    if ( *(_QWORD *)(qword_140041E50 + 88) > 0xFui64 )
      v58 = (_QWORD *)*v58;
    *(_OWORD *)lpMem = 0i64;
    v268 = 0i64;
    v60 = v59 + 17;
    v61 = 15i64;
    v62 = lpMem;
    if ( (unsigned __int64)(v59 + 17) <= 0xF )
      goto LABEL_89;
    v61 = v60 | 0xF;
    if ( (v60 | 0xFui64) > 0x7FFFFFFFFFFFFFFFi64 )
    {
      v61 = 0x7FFFFFFFFFFFFFFFi64;
      v63 = 0x8000000000000027ui64;
LABEL_78:
      v64 = operator new(v63);
      if ( !v64 )
        goto LABEL_404;
      v62 = (_QWORD *)(((unsigned __int64)v64 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
      *(v62 - 1) = v64;
      goto LABEL_88;
    }
    if ( v61 < 0x16 )
      v61 = 22i64;
    v65 = v61 + 1;
    if ( v61 == -1i64 )
    {
      v62 = 0i64;
    }
    else
    {
      if ( v65 >= 0x1000 )
      {
        v63 = v61 + 40;
        if ( v61 + 40 <= v61 + 1 )
          sub_1400018C0();
        goto LABEL_78;
      }
      v62 = operator new(v65);
    }
LABEL_88:
    lpMem[0] = v62;
LABEL_89:
    *(_QWORD *)&v268 = v59 + 17;
    *((_QWORD *)&v268 + 1) = v61;
    sub_140029770(v62, v58, v59);
    *(_OWORD *)((char *)v62 + v59) = xmmword_140039710;
    *((_BYTE *)v62 + v59 + 16) = 10;
    *((_BYTE *)v62 + v60) = 0;
    v67 = lpMem;
    if ( *((_QWORD *)&v268 + 1) > 0xFui64 )
      v67 = (LPVOID *)lpMem[0];
    sub_140006050(v66, v67, v268);
    if ( *((_QWORD *)&v268 + 1) <= 0xFui64 )
      goto LABEL_95;
    v68 = lpMem[0];
    if ( (unsigned __int64)(*((_QWORD *)&v268 + 1) + 1i64) < 0x1000
      || (v68 = (void *)*((_QWORD *)lpMem[0] - 1), (unsigned __int64)(lpMem[0] - v68 - 8) <= 0x1F) )
    {
      sub_140009D20(v68);
LABEL_95:
      v259();
      v18 = (char *)v274[0];
      goto LABEL_23;
    }
LABEL_404:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  v295[0] = 2;
  if ( v266(v56, 4444i64, &v271) == -1 )
  {
    v69 = sub_1400054F0(&v214, qword_140041E50 + 448, " failed\n");
    sub_140005A40(v70, v69);
    sub_140005E60(&v214);
    sub_140005B40(v274);
    sub_140005E60(v269);
    goto LABEL_396;
  }
  v295[1] = v271;
  v71 = 0;
  v72 = (__m128i)_mm_and_ps(v7, (__m128)xmmword_140039800);
  v73 = _mm_packus_epi16(v72, v72);
  v235 = _mm_packus_epi16(v73, v73);
  v236 = v235;
  v74 = (unsigned int *)a2389;
  v75 = v235.m128i_i32[0];
  do
  {
    *(v74 - 1) = _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                              (__m128)_mm_cvtsi32_si128(v75),
                                              (__m128)_mm_cvtsi32_si128(*(v74 - 1))));
    *v74 = _mm_cvtsi128_si32((__m128i)_mm_xor_ps((__m128)_mm_cvtsi32_si128(*v74), (__m128)_mm_cvtsi32_si128(v75)));
    v74[1] = _mm_cvtsi128_si32((__m128i)_mm_xor_ps((__m128)_mm_cvtsi32_si128(v75), (__m128)_mm_cvtsi32_si128(v74[1])));
    v71 += 12;
    v74 += 3;
  }
  while ( v71 < 0xC );
  if ( (unsigned __int64)(int)v71 < 0xF )
  {
    v76 = (char *)&unk_14003FC90 + (int)v71;
    do
    {
      *v76 ^= v203;
      ++v71;
      ++v76;
    }
    while ( v71 < 0xF );
  }
  v296 = v265(&unk_14003FC90);
  if ( v261(v57, v295, 16i64) == -1 )
  {
    v77 = (_QWORD *)(qword_140041E50 + 96);
    v78 = *(_QWORD *)(qword_140041E50 + 112);
    if ( (unsigned __int64)(0x7FFFFFFFFFFFFFFFi64 - v78) < 8 )
      unknown_libname_3();
    if ( *(_QWORD *)(qword_140041E50 + 120) > 0xFui64 )
      v77 = (_QWORD *)*v77;
    *(_OWORD *)lpMem = 0i64;
    v268 = 0i64;
    v79 = v78 + 8;
    v80 = 15i64;
    v81 = lpMem;
    if ( (unsigned __int64)(v78 + 8) <= 0xF )
      goto LABEL_121;
    v80 = v79 | 0xF;
    if ( (v79 | 0xFui64) > 0x7FFFFFFFFFFFFFFFi64 )
    {
      v80 = 0x7FFFFFFFFFFFFFFFi64;
      v82 = 0x8000000000000027ui64;
LABEL_110:
      v83 = operator new(v82);
      if ( !v83 )
        goto LABEL_407;
      v81 = (_QWORD *)(((unsigned __int64)v83 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
      *(v81 - 1) = v83;
      goto LABEL_120;
    }
    if ( v80 < 0x16 )
      v80 = 22i64;
    v84 = v80 + 1;
    if ( v80 == -1i64 )
    {
      v81 = 0i64;
    }
    else
    {
      if ( v84 >= 0x1000 )
      {
        v82 = v80 + 40;
        if ( v80 + 40 <= v80 + 1 )
          sub_1400018C0();
        goto LABEL_110;
      }
      v81 = operator new(v84);
    }
LABEL_120:
    lpMem[0] = v81;
LABEL_121:
    *(_QWORD *)&v268 = v78 + 8;
    *((_QWORD *)&v268 + 1) = v80;
    sub_140029770(v81, v77, v78);
    *(_QWORD *)((char *)v81 + v78) = 0xA64656C69616620i64;
    *((_BYTE *)v81 + v79) = 0;
    v86 = lpMem;
    if ( *((_QWORD *)&v268 + 1) > 0xFui64 )
      v86 = (LPVOID *)lpMem[0];
    sub_140006050(v85, v86, v268);
    if ( *((_QWORD *)&v268 + 1) <= 0xFui64 )
      goto LABEL_127;
    v87 = lpMem[0];
    if ( (unsigned __int64)(*((_QWORD *)&v268 + 1) + 1i64) < 0x1000
      || (v87 = (void *)*((_QWORD *)lpMem[0] - 1), (unsigned __int64)(lpMem[0] - v87 - 8) <= 0x1F) )
    {
      sub_140009D20(v87);
LABEL_127:
      v264(v57);
      v259();
      v18 = (char *)v274[0];
      goto LABEL_23;
    }
LABEL_407:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  v88 = v269;
  if ( v270.m128i_i64[1] > 0xFui64 )
    v88 = (__int64 *)v269[0];
  if ( v262(v57, v88, v270.m128i_u32[0], 0i64) == -1 )
  {
    v89 = (_QWORD *)(qword_140041E50 + 224);
    v90 = *(_QWORD *)(qword_140041E50 + 240);
    if ( (unsigned __int64)(0x7FFFFFFFFFFFFFFFi64 - v90) < 8 )
      unknown_libname_3();
    if ( *(_QWORD *)(qword_140041E50 + 248) > 0xFui64 )
      v89 = (_QWORD *)*v89;
    *(_OWORD *)lpMem = 0i64;
    v268 = 0i64;
    v91 = v90 + 8;
    v92 = 15i64;
    v93 = lpMem;
    if ( (unsigned __int64)(v90 + 8) <= 0xF )
      goto LABEL_148;
    v92 = v91 | 0xF;
    if ( (v91 | 0xFui64) > 0x7FFFFFFFFFFFFFFFi64 )
    {
      v92 = 0x7FFFFFFFFFFFFFFFi64;
      v94 = 0x8000000000000027ui64;
LABEL_137:
      v95 = operator new(v94);
      if ( !v95 )
        goto LABEL_410;
      v93 = (_QWORD *)(((unsigned __int64)v95 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
      *(v93 - 1) = v95;
      goto LABEL_147;
    }
    if ( v92 < 0x16 )
      v92 = 22i64;
    v96 = v92 + 1;
    if ( v92 == -1i64 )
    {
      v93 = 0i64;
    }
    else
    {
      if ( v96 >= 0x1000 )
      {
        v94 = v92 + 40;
        if ( v92 + 40 <= v92 + 1 )
          sub_1400018C0();
        goto LABEL_137;
      }
      v93 = operator new(v96);
    }
LABEL_147:
    lpMem[0] = v93;
LABEL_148:
    *(_QWORD *)&v268 = v90 + 8;
    *((_QWORD *)&v268 + 1) = v92;
    sub_140029770(v93, v89, v90);
    *(_QWORD *)((char *)v93 + v90) = 0xA64656C69616620i64;
    *((_BYTE *)v93 + v91) = 0;
    v98 = lpMem;
    if ( *((_QWORD *)&v268 + 1) > 0xFui64 )
      v98 = (LPVOID *)lpMem[0];
    sub_140006050(v97, v98, v268);
    if ( *((_QWORD *)&v268 + 1) <= 0xFui64 )
    {
LABEL_154:
      v264(v57);
      v259();
      v100 = v274[0];
      if ( v274[0] )
      {
        if ( ((v275 - (unsigned __int64)v274[0]) & 0xFFFFFFFFFFFFFFF8ui64) >= 0x1000 )
        {
          v100 = (void *)*((_QWORD *)v274[0] - 1);
          if ( (unsigned __int64)(v274[0] - v100 - 8) > 0x1F )
            goto LABEL_434;
        }
        sub_140009D20(v100);
      }
      if ( v270.m128i_i64[1] > 0xFui64 )
      {
        v101 = (void *)v269[0];
        if ( (unsigned __int64)(v270.m128i_i64[1] + 1) >= 0x1000 )
        {
          v101 = *(void **)(v269[0] - 8);
          if ( (unsigned __int64)(v269[0] - (_QWORD)v101 - 8) > 0x1F )
            goto LABEL_435;
        }
        sub_140009D20(v101);
      }
      v270 = _mm_load_si128((const __m128i *)&xmmword_1400397F0);
      LOBYTE(v269[0]) = 0;
      sub_140005E60(v272);
      goto LABEL_36;
    }
    v99 = lpMem[0];
    if ( (unsigned __int64)(*((_QWORD *)&v268 + 1) + 1i64) < 0x1000
      || (v99 = (void *)*((_QWORD *)lpMem[0] - 1), (unsigned __int64)(lpMem[0] - v99 - 8) <= 0x1F) )
    {
      sub_140009D20(v99);
      goto LABEL_154;
    }
LABEL_410:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  v217 = 0i64;
  v218 = 0i64;
  while ( 1 )
  {
    v102 = 15i64;
    while ( 1 )
    {
      v103 = v263(v57, v309, 20000i64, 0i64);
      if ( v103 <= 0 )
        break;
      sub_140006350(&v217, *((_QWORD *)&v217 + 1), v309, v103);
    }
    if ( !v103 )
      break;
    v188 = (_QWORD *)(qword_140041E50 + 256);
    v189 = *(_QWORD *)(qword_140041E50 + 272);
    if ( (unsigned __int64)(0x7FFFFFFFFFFFFFFFi64 - v189) < 7 )
      unknown_libname_3();
    if ( *(_QWORD *)(qword_140041E50 + 280) > 0xFui64 )
      v188 = (_QWORD *)*v188;
    *(_OWORD *)lpMem = 0i64;
    v268 = 0i64;
    v190 = v189 + 7;
    v191 = lpMem;
    if ( (unsigned __int64)(v189 + 7) > 0xF )
    {
      v102 = v190 | 0xF;
      if ( (v190 | 0xFui64) > 0x7FFFFFFFFFFFFFFFi64 )
      {
        v102 = 0x7FFFFFFFFFFFFFFFi64;
        v192 = 0x8000000000000027ui64;
        goto LABEL_378;
      }
      if ( v102 < 0x16 )
        v102 = 22i64;
      v194 = v102 + 1;
      if ( v102 == -1i64 )
      {
        v191 = 0i64;
      }
      else if ( v194 < 0x1000 )
      {
        v191 = operator new(v194);
      }
      else
      {
        v192 = v102 + 40;
        if ( v102 + 40 <= v102 + 1 )
          sub_1400018C0();
LABEL_378:
        v193 = operator new(v192);
        if ( !v193 )
          goto LABEL_440;
        v191 = (_QWORD *)(((unsigned __int64)v193 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
        *(v191 - 1) = v193;
      }
      lpMem[0] = v191;
    }
    *(_QWORD *)&v268 = v189 + 7;
    *((_QWORD *)&v268 + 1) = v102;
    sub_140029770(v191, v188, v189);
    *(_DWORD *)((char *)v191 + v189) = 1920099616;
    *(_WORD *)((char *)v191 + v189 + 4) = 29295;
    *((_BYTE *)v191 + v189 + 6) = 10;
    *((_BYTE *)v191 + v190) = 0;
    v198 |= 4u;
    v196 = lpMem;
    if ( *((_QWORD *)&v268 + 1) > 0xFui64 )
      v196 = (LPVOID *)lpMem[0];
    sub_140006050(v195, v196, v268);
    if ( *((_QWORD *)&v268 + 1) > 0xFui64 )
    {
      v197 = lpMem[0];
      if ( (unsigned __int64)(*((_QWORD *)&v268 + 1) + 1i64) >= 0x1000 )
      {
        v197 = (void *)*((_QWORD *)lpMem[0] - 1);
        if ( (unsigned __int64)(lpMem[0] - v197 - 8) > 0x1F )
LABEL_440:
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      sub_140009D20(v197);
    }
    Sleep(0x7530u);
    v17 = (void (__fastcall *)(_QWORD, LPVOID, unsigned int *))v245;
  }
  v264(v57);
  v259();
  v17(0i64, 0i64, &v238);
  v104 = (char *)v274[0];
  v17(v238, v274[0], 0i64);
  for ( j = 0; ; ++j )
  {
    if ( j >= v238 )
    {
      v182 = (void *)v217;
      if ( (_QWORD)v217 )
      {
        if ( (unsigned __int64)(v218 - v217) >= 0x1000 )
        {
          v182 = *(void **)(v217 - 8);
          if ( (unsigned __int64)(v217 - (_QWORD)v182 - 8) > 0x1F )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        }
        sub_140009D20(v182);
        v217 = 0i64;
        v218 = 0i64;
      }
      v183 = v274[0];
      if ( v274[0] )
      {
        if ( ((v275 - (unsigned __int64)v274[0]) & 0xFFFFFFFFFFFFFFF8ui64) >= 0x1000 )
        {
          v183 = (void *)*((_QWORD *)v274[0] - 1);
          if ( (unsigned __int64)(v274[0] - v183 - 8) > 0x1F )
            goto LABEL_434;
        }
        sub_140009D20(v183);
      }
      if ( v270.m128i_i64[1] > 0xFui64 )
      {
        v184 = (void *)v269[0];
        if ( (unsigned __int64)(v270.m128i_i64[1] + 1) >= 0x1000 )
        {
          v184 = *(void **)(v269[0] - 8);
          if ( (unsigned __int64)(v269[0] - (_QWORD)v184 - 8) > 0x1F )
            goto LABEL_435;
        }
        sub_140009D20(v184);
      }
      v185 = _mm_load_si128((const __m128i *)&xmmword_1400397F0);
      v270 = v185;
      LOBYTE(v269[0]) = 0;
      if ( v273.m128i_i64[1] > 0xFui64 )
      {
        v186 = (void *)v272[0];
        if ( (unsigned __int64)(v273.m128i_i64[1] + 1) >= 0x1000 )
        {
          v186 = *(void **)(v272[0] - 8);
          if ( (unsigned __int64)(v272[0] - (_QWORD)v186 - 8) > 0x1F )
            goto LABEL_436;
        }
        sub_140009D20(v186);
      }
      v273 = v185;
      LOBYTE(v272[0]) = 0;
      if ( v278 > 0xF )
      {
        v187 = (void *)v276[0];
        if ( v278 + 1 >= 0x1000 )
        {
          v187 = *(void **)(v276[0] - 8);
          if ( (unsigned __int64)(v276[0] - (_QWORD)v187 - 8) > 0x1F )
            goto LABEL_437;
        }
        sub_140009D20(v187);
      }
      return 0;
    }
    v105 = &v104[8 * j];
    v246(*(_QWORD *)v105, 0xFFFFFFFFi64, 0i64, 0i64, &v239);
    v106 = v239;
    v223 = 0i64;
    v224 = 0i64;
    if ( v239 )
    {
      v107 = 8i64 * v239;
      if ( v107 )
      {
        if ( v107 < 0x1000 )
        {
          v108 = operator new(8i64 * v239);
          v213 = v108;
        }
        else
        {
          if ( v107 + 39 <= v107 )
            sub_1400018C0();
          v109 = operator new(v107 + 39);
          if ( !v109 )
LABEL_432:
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          v108 = (_QWORD *)(((unsigned __int64)v109 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
          v213 = v108;
          *(v108 - 1) = v109;
        }
      }
      else
      {
        v108 = 0i64;
        v213 = 0i64;
      }
      *(_QWORD *)&v223 = v108;
      v224 = (char *)&v108[v107 / 8];
      sub_140029E10(v108, 0i64, v107);
      *((_QWORD *)&v223 + 1) = &v108[v107 / 8];
      v106 = v239;
    }
    else
    {
      v108 = (_QWORD *)v223;
      v213 = (_QWORD *)v223;
    }
    v246(*(_QWORD *)v105, 0xFFFFFFFFi64, v106, v108, 0i64);
    v110 = 0i64;
LABEL_181:
    v219 = v110;
    if ( (unsigned int)v110 < v239 )
      break;
    if ( v108 )
    {
      v181 = (char *)v108;
      if ( ((v224 - (char *)v108) & 0xFFFFFFFFFFFFFFF8ui64) >= 0x1000 )
      {
        v108 = (_QWORD *)*(v108 - 1);
        if ( (unsigned __int64)(v181 - (char *)v108 - 8) > 0x1F )
          goto LABEL_432;
      }
      sub_140009D20(v108);
    }
    v104 = (char *)v274[0];
  }
  v281 = v108[v110];
  v212 = v247(0i64, 1i64, &v281, 0i64, 0i64, &v237);
  v220 = v248(v212, v281, 0i64, &v237);
  v225 = 0i64;
  v233 = &unk_14003FCA0;
  v111 = (char *)operator new(8ui64);
  *(_QWORD *)&v225 = v111;
  v226 = v111 + 8;
  *(_QWORD *)v111 = &unk_14003FCA0;
  *((_QWORD *)&v225 + 1) = v111 + 8;
  v112 = 0;
  v113 = *((_QWORD *)&v217 + 1);
  v114 = v217;
  if ( *((_QWORD *)&v217 + 1) != (_QWORD)v217 )
  {
    v115 = 0i64;
    do
    {
      *(_BYTE *)(v114 + v115) ^= v203;
      ++v112;
      ++v115;
      v113 = *((_QWORD *)&v217 + 1);
      v114 = v217;
    }
    while ( (unsigned __int64)v112 < *((_QWORD *)&v217 + 1) - (_QWORD)v217 );
  }
  v227 = 0i64;
  v235.m128i_i64[0] = v114;
  v235.m128i_i64[1] = v113 - v114;
  v116 = (__int64 *)operator new(0x10ui64);
  *(_QWORD *)&v227 = v116;
  v117 = (__int64)(v116 + 2);
  v234 = v116 + 2;
  v228 = v116 + 2;
  sub_140029770(v116, &v235, 16i64);
  *((_QWORD *)&v227 + 1) = v116 + 2;
  v118 = v277;
  v210 = v277;
  v119 = v116;
  v233 = v116 + 2;
  while ( 2 )
  {
    v222 = v119;
    if ( v119 == (__int64 *)v117 )
    {
      if ( v116 )
      {
        v179 = v116;
        if ( (((char *)v228 - (char *)v116) & 0xFFFFFFFFFFFFFFF0ui64) >= 0x1000 )
        {
          v116 = (__int64 *)*(v116 - 1);
          if ( (unsigned __int64)((char *)v179 - (char *)v116 - 8) > 0x1F )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        }
        sub_140009D20(v116);
      }
      if ( v111 )
      {
        v180 = v111;
        if ( ((v226 - v111) & 0xFFFFFFFFFFFFFFF8ui64) >= 0x1000 )
        {
          v111 = (char *)*((_QWORD *)v111 - 1);
          if ( (unsigned __int64)(v180 - v111 - 8) > 0x1F )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        }
        sub_140009D20(v111);
      }
      v110 = (unsigned int)(v219 + 1);
      goto LABEL_181;
    }
    v229 = 0i64;
    *(_QWORD *)&v229 = operator new(0x56Dui64);
    v120 = v229 + 1389;
    v230 = v229 + 1389;
    sub_140029E10(v229, 0i64, 1389i64);
    *((_QWORD *)&v229 + 1) = v120;
    *(_OWORD *)lpMem = 0i64;
    v121 = operator new(4ui64);
    lpMem[0] = v121;
    *(_QWORD *)&v268 = v121 + 1;
    *v121 = 0;
    lpMem[1] = v121 + 1;
    v122 = v118;
    v231 = 0i64;
    v123 = 0i64;
    v232 = 0i64;
    if ( v210 )
    {
      if ( v122 > 0x7FFFFFFFFFFFFFFFi64 )
        unknown_libname_5();
      if ( v122 < 0x1000 )
      {
        v126 = operator new(v122);
      }
      else
      {
        if ( v122 + 39 <= v122 )
          sub_1400018C0();
        v124 = operator new(v122 + 39);
        v125 = v124;
        if ( !v124 )
          goto LABEL_420;
        v126 = (_QWORD *)(((unsigned __int64)v124 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
        *(v126 - 1) = v125;
      }
      *(_QWORD *)&v231 = v126;
      v123 = (char *)v126 + v122;
      v232 = (__int64)v126 + v122;
      sub_140029E10(v126, 0i64, v122);
      *((_QWORD *)&v231 + 1) = v123;
    }
    v291 = v222[1];
    v298 = *v222;
    v221 = v256(v212, 1i64, &v281, &v291, &v298, &v280, &v237);
    v127 = (_QWORD *)(qword_140041E68 + 576);
    v200 = qword_140041E68 + 576;
    v128 = *(_QWORD *)(qword_140041E68 + 592);
    v207 = v128;
    if ( (unsigned __int64)(0x7FFFFFFFFFFFFFFFi64 - v128) < 7 )
      unknown_libname_3();
    if ( *(_QWORD *)(qword_140041E68 + 600) > 0xFui64 )
    {
      v127 = (_QWORD *)*v127;
      v200 = (__int64)v127;
    }
    v214 = 0i64;
    v215 = 0i64;
    v216 = 0i64;
    v129 = v128 + 7;
    v204 = v128 + 7;
    v130 = 15i64;
    v131 = &v214;
    if ( (unsigned __int64)(v128 + 7) > 0xF )
    {
      v130 = v129 | 0xF;
      if ( (v129 | 0xFui64) <= 0x7FFFFFFFFFFFFFFFi64 )
      {
        if ( v130 < 0x16 )
          v130 = 22i64;
        v134 = v130 + 1;
        if ( v130 == -1i64 )
        {
          v131 = 0i64;
LABEL_212:
          *(_QWORD *)&v214 = v131;
          goto LABEL_213;
        }
        if ( v134 < 0x1000 )
        {
          v131 = (__int128 *)operator new(v134);
LABEL_211:
          v128 = v207;
          v129 = v204;
          v127 = (_QWORD *)v200;
          goto LABEL_212;
        }
        v132 = v130 + 40;
        if ( v130 + 40 <= v130 + 1 )
          sub_1400018C0();
      }
      else
      {
        v130 = 0x7FFFFFFFFFFFFFFFi64;
        v132 = 0x8000000000000027ui64;
      }
      v133 = operator new(v132);
      if ( !v133 )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v131 = (__int128 *)(((unsigned __int64)v133 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
      *((_QWORD *)v131 - 1) = v133;
      goto LABEL_211;
    }
LABEL_213:
    v215 = v129;
    v216 = v130;
    sub_140029770(v131, v127, v128);
    *(_DWORD *)((char *)v131 + v207) = 1767990816;
    *(_WORD *)((char *)v131 + v207 + 4) = 25964;
    *(_WORD *)((char *)v131 + v207 + 6) = 100;
    v199 = v198 | 2;
    sub_1400025C0(v237, (__int64)&v214);
    v214 = 0i64;
    v215 = 0i64;
    v216 = 0i64;
    sub_140006590(&v214, "Invalid binary", 14i64);
    sub_1400025C0(v280, (__int64)&v214);
    v237 = v249(v221, 1i64, &v281, 0i64, 0i64, 0i64);
    v135 = (_QWORD *)(qword_140041E68 + 320);
    v208 = qword_140041E68 + 320;
    v136 = *(_QWORD *)(qword_140041E68 + 336);
    v201 = v136;
    if ( (unsigned __int64)(0x7FFFFFFFFFFFFFFFi64 - v136) < 7 )
      unknown_libname_3();
    if ( *(_QWORD *)(qword_140041E68 + 344) > 0xFui64 )
    {
      v135 = (_QWORD *)*v135;
      v208 = (__int64)v135;
    }
    v214 = 0i64;
    v215 = 0i64;
    v216 = 0i64;
    v137 = v136 + 7;
    v205 = v136 + 7;
    v138 = 15i64;
    v139 = &v214;
    if ( (unsigned __int64)(v136 + 7) > 0xF )
    {
      v138 = v137 | 0xF;
      if ( (v137 | 0xFui64) > 0x7FFFFFFFFFFFFFFFi64 )
      {
        v138 = 0x7FFFFFFFFFFFFFFFi64;
        v140 = 0x8000000000000027ui64;
        goto LABEL_219;
      }
      if ( v138 < 0x16 )
        v138 = 22i64;
      v142 = v138 + 1;
      if ( v138 == -1i64 )
      {
        v139 = 0i64;
      }
      else
      {
        if ( v142 < 0x1000 )
        {
          v139 = (__int128 *)operator new(v142);
        }
        else
        {
          v140 = v138 + 40;
          if ( v138 + 40 <= v138 + 1 )
            sub_1400018C0();
LABEL_219:
          v141 = operator new(v140);
          if ( !v141 )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          v139 = (__int128 *)(((unsigned __int64)v141 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
          *((_QWORD *)v139 - 1) = v141;
        }
        v136 = v201;
        v137 = v205;
        v135 = (_QWORD *)v208;
      }
      *(_QWORD *)&v214 = v139;
    }
    v215 = v137;
    v216 = v138;
    sub_140029770(v139, v135, v136);
    *(_DWORD *)((char *)v139 + v201) = 1767990816;
    *(_WORD *)((char *)v139 + v201 + 4) = 25964;
    *(_WORD *)((char *)v139 + v201 + 6) = 100;
    v198 = v199 | 1;
    sub_1400025C0(v237, (__int64)&v214);
    v143 = v250;
    v202 = v250(v221, "stage1", &v237);
    v206 = v143(v221, "stage2", &v237);
    v283 = v277;
    v144 = v276;
    if ( v278 > 0xF )
      v144 = (__int64 *)v276[0];
    v145 = 0i64;
    if ( v277 >= 2 )
    {
      LOBYTE(v145) = *((_BYTE *)v144 + v277 - 1) == 61;
      if ( *((_BYTE *)v144 + v277 - 2) == 61 )
        ++v145;
    }
    v146 = 3 * (v277 >> 2) - v145;
    v147 = j__calloc_base(v146, 1ui64);
    v209 = (__int64 *)j__calloc_base(v146, 1ui64);
    v148 = v276;
    if ( v278 > 0xF )
      v148 = (__int64 *)v276[0];
    v284 = v251(v212, 33i64, v283, v148, &v237);
    v282 = v251(v212, 4i64, v146, 0i64, &v237);
    v286 = v251(v212, 2i64, v146, 0i64, &v237);
    v252(v202, 0i64, 8i64, &v284);
    v252(v202, 1i64, 4i64, (__int64 *)&v283);
    v252(v202, 2i64, 8i64, &v282);
    v292 = v283 >> 2;
    v254(v220, v202, 1i64, 0i64, &v292, 0i64, 0, 0i64, 0i64);
    v255(v220);
    v253(v220, v282, 1i64, 0i64, v146, (__int64 *)v147, 0, 0i64, 0i64);
    if ( v147[4] == 117
      && v147[5] == 112
      && v147[8] == 95
      && v147[11] == 49
      && v147[12] == 118
      && v147[17] == 107
      && v147[18] == 101
      && v147[19] == 121
      && v147[20] == 95
      && v147[22] == 101
      && v147[28] == 51
      && v147[29] == 100
      && v147[36] == 52
      && v147[39] == 95
      && v147[43] == 52
      && v147[44] == 48
      && v147[49] == 52
      && v147[60] == 49
      && v147[64] == 52
      && v147[67] == 100
      && v147[68] == 102
      && v147[72] == 52
      && v147[79] == 55
      && v147[82] == 50
      && v147[84] == 48
      && v147[86] == 52
      && v147[92] == 53
      && v147[98] == 102
      && v147[99] == 102 )
    {
      v279 = v146;
      v150 = v252;
      v252(v206, 0i64, 8i64, &v282);
      v150(v206, 1i64, 8i64, &v286);
      v150(v206, 2i64, 4i64, (__int64 *)&v279);
      v293 = v279;
      v151 = v220;
      v254(v220, v206, 1i64, 0i64, (unsigned __int64 *)&v293, 0i64, 0, 0i64, 0i64);
      v255(v151);
      v253(v151, v286, 1i64, 0i64, v146, v209, 0, 0i64, 0i64);
      v152 = (__int64 (__fastcall *)(__int64, __int64, __int64, void *, unsigned int *))v251;
      v289 = v251(v212, 33i64, v146, v209, &v237);
      v290 = v152(v212, 33i64, 1381i64, &unk_14003FCA0, &v237);
      v285 = v152(v212, 2i64, 1381i64, 0i64, &v237);
      v153 = v250(v221, "aescbc", &v237);
      v150(v153, 0i64, 8i64, &v284);
      v150(v153, 1i64, 4i64, (__int64 *)&v283);
      v150(v153, 2i64, 8i64, &v289);
      v288 = v146;
      v150(v153, 3i64, 4i64, (__int64 *)&v288);
      v150(v153, 4i64, 8i64, &v290);
      v287 = 1381;
      v150(v153, 5i64, 4i64, (__int64 *)&v287);
      v150(v153, 6i64, 8i64, &v285);
      v294 = 1i64;
      v254(v151, v153, 1i64, 0i64, (unsigned __int64 *)&v294, 0i64, 0, 0i64, 0i64);
      v255(v151);
      j__malloc_base(0x565ui64);
      v154 = v229;
      v253(v151, v285, 1i64, 0i64, 1381i64, (__int64 *)v229, 0, 0i64, 0i64);
      v303 = 2121818972;
      v304 = 1265003391;
      v305 = 1768253030;
      v306 = 10;
      v299 = 1146638145;
      v300 = 943277647;
      v301 = 1179012644;
      v302 = 10;
      v155 = 0;
      v156 = 0i64;
      v157 = v236.m128i_i32[0];
      do
      {
        *(int *)((char *)&v303 + v156) = _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                                      (__m128)_mm_cvtsi32_si128(*(int *)((char *)&v303 + v156)),
                                                                      (__m128)_mm_cvtsi32_si128(v157)));
        *(int *)((char *)&v299 + v156) = _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                                      (__m128)_mm_cvtsi32_si128(*(int *)((char *)&v299 + v156)),
                                                                      (__m128)_mm_cvtsi32_si128(v157)));
        *(int *)((char *)&v304 + v156) = _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                                      (__m128)_mm_cvtsi32_si128(*(int *)((char *)&v304 + v156)),
                                                                      (__m128)_mm_cvtsi32_si128(v157)));
        *(int *)((char *)&v300 + v156) = _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                                      (__m128)_mm_cvtsi32_si128(*(int *)((char *)&v300 + v156)),
                                                                      (__m128)_mm_cvtsi32_si128(v157)));
        *(int *)((char *)&v305 + v156) = _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                                      (__m128)_mm_cvtsi32_si128(*(int *)((char *)&v305 + v156)),
                                                                      (__m128)_mm_cvtsi32_si128(v157)));
        *(int *)((char *)&v301 + v156) = _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                                      (__m128)_mm_cvtsi32_si128(*(int *)((char *)&v301 + v156)),
                                                                      (__m128)_mm_cvtsi32_si128(v157)));
        v155 += 12;
        v156 += 12i64;
      }
      while ( v155 < 0xC );
      if ( (unsigned __int64)(int)v155 < 0xD )
      {
        v158 = (char *)&v299 + (int)v155;
        do
        {
          v158[(char *)&v303 - (char *)&v299] ^= v203;
          *v158 ^= v203;
          ++v155;
          ++v158;
        }
        while ( v155 < 0xD );
      }
      v159 = 0i64;
      v160 = sub_140005250(&v299);
      v161 = *(unsigned int *)(*(int *)(v160 + 60) + v160 + 136);
      v162 = *(_DWORD *)(v161 + v160 + 24);
      do
      {
        v163 = 0;
        if ( v162 )
        {
          while ( 1 )
          {
            v164 = (_BYTE *)(v160 + *(unsigned int *)(v160 + *(unsigned int *)(v161 + v160 + 32) + 4i64 * v163));
            if ( v164 )
            {
              if ( *v164 == 71
                && v164[1] == 101
                && v164[2] == 116
                && v164[3] == 80
                && v164[4] == 114
                && v164[5] == 111
                && v164[6] == 99
                && v164[7] == 65
                && v164[8] == 100
                && v164[9] == 100
                && v164[10] == 114
                && v164[11] == 101
                && v164[12] == 115
                && v164[13] == 115 )
              {
                break;
              }
            }
            if ( ++v163 >= v162 )
              goto LABEL_292;
          }
          v159 = (__int64 (__fastcall *)(__int64, int *))(v160
                                                        + *(unsigned int *)(v160
                                                                          + *(unsigned int *)(v161 + v160 + 28)
                                                                          + 4i64
                                                                          * *(unsigned __int16 *)(v160
                                                                                                + *(unsigned int *)(v161 + v160 + 36)
                                                                                                + 2i64 * v163)));
        }
LABEL_292:
        ;
      }
      while ( !v159 );
      v165 = (__int64 (__fastcall *)(_QWORD, __int64, __int64, __int64))v159(v160, &v303);
      v166 = v165(0i64, 1389i64, 12288i64, 64i64);
      sub_140029770(v166, v154, v230 - v154);
      ((void (*)(void))(v166 + 272))();
      v167 = v240;
      v240(v284);
      v167(v286);
      v167(v282);
      v167(v285);
      v167(v290);
      v167(v289);
      v168 = v241;
      v241(v206);
      v168(v153);
      v168(v202);
      v242(v221);
      v243(v220);
      v244(v212);
      sub_140005BB0(&v231);
      sub_140005A60(lpMem);
      v108 = v213;
      v117 = (__int64)v234;
      v118 = v210;
      v116 = (__int64 *)v227;
      v111 = (char *)v225;
      sub_140005BB0(&v229);
      v119 = v222 + 2;
      continue;
    }
    break;
  }
  sub_1400056F0(v149, "stage1 check failed\n");
  v169 = (void *)v231;
  if ( (_QWORD)v231 )
  {
    if ( (unsigned __int64)&v123[-v231] >= 0x1000 )
    {
      v169 = *(void **)(v231 - 8);
      if ( (unsigned __int64)(v231 - (_QWORD)v169 - 8) > 0x1F )
LABEL_420:
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v169);
  }
  if ( v121 )
    sub_140009D20(v121);
  v170 = (void *)v229;
  if ( (_QWORD)v229 )
  {
    if ( (unsigned __int64)(v230 - v229) >= 0x1000 )
    {
      if ( (unsigned __int64)(v229 - *(_QWORD *)(v229 - 8) - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v170 = *(void **)(v229 - 8);
    }
    sub_140009D20(v170);
  }
  v171 = (void *)v227;
  if ( (_QWORD)v227 )
  {
    if ( ((unsigned __int64)((unsigned __int64)v228 - v227) & 0xFFFFFFFFFFFFFFF0ui64) >= 0x1000 )
    {
      v171 = *(void **)(v227 - 8);
      if ( (unsigned __int64)(v227 - (_QWORD)v171 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v171);
  }
  v172 = (void *)v225;
  if ( (_QWORD)v225 )
  {
    if ( ((unsigned __int64)&v226[-v225] & 0xFFFFFFFFFFFFFFF8ui64) >= 0x1000 )
    {
      v172 = *(void **)(v225 - 8);
      if ( (unsigned __int64)(v225 - (_QWORD)v172 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v172);
  }
  v173 = v213;
  if ( v213 )
  {
    if ( ((v224 - (char *)v213) & 0xFFFFFFFFFFFFFFF8ui64) >= 0x1000 )
    {
      v173 = (_BYTE *)*(v213 - 1);
      if ( (unsigned __int64)((char *)v213 - v173 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v173);
  }
  v174 = (void *)v217;
  if ( (_QWORD)v217 )
  {
    if ( (unsigned __int64)(v218 - v217) >= 0x1000 )
    {
      v174 = *(void **)(v217 - 8);
      if ( (unsigned __int64)(v217 - (_QWORD)v174 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v174);
    v217 = 0i64;
    v218 = 0i64;
  }
  v175 = v274[0];
  if ( v274[0] )
  {
    if ( ((v275 - (unsigned __int64)v274[0]) & 0xFFFFFFFFFFFFFFF8ui64) >= 0x1000 )
    {
      v175 = (void *)*((_QWORD *)v274[0] - 1);
      if ( (unsigned __int64)(v274[0] - v175 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v175);
  }
  if ( v270.m128i_i64[1] > 0xFui64 )
  {
    v176 = (void *)v269[0];
    if ( (unsigned __int64)(v270.m128i_i64[1] + 1) >= 0x1000 )
    {
      v176 = *(void **)(v269[0] - 8);
      if ( (unsigned __int64)(v269[0] - (_QWORD)v176 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v176);
  }
  v177 = _mm_load_si128((const __m128i *)&xmmword_1400397F0);
  v270 = v177;
  LOBYTE(v269[0]) = 0;
  if ( v273.m128i_i64[1] > 0xFui64 )
  {
    v178 = (void *)v272[0];
    if ( (unsigned __int64)(v273.m128i_i64[1] + 1) >= 0x1000 )
    {
      v178 = *(void **)(v272[0] - 8);
      if ( (unsigned __int64)(v272[0] - (_QWORD)v178 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009D20(v178);
  }
  v273 = v177;
  LOBYTE(v272[0]) = 0;
  if ( v278 <= 0xF )
    return -1;
  v38 = (void *)v276[0];
  if ( v278 + 1 >= 0x1000 )
  {
    v38 = *(void **)(v276[0] - 8);
    if ( (unsigned __int64)(v276[0] - (_QWORD)v38 - 8) > 0x1F )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
LABEL_39:
  sub_140009D20(v38);
  return -1;
}


// --- Function: sub_140005240 ---
__int64 __fastcall sub_140005240(__int64 a1)
{
  __int64 result; // rax

  result = 0i64;
  *(_OWORD *)a1 = 0i64;
  *(_QWORD *)(a1 + 16) = 0i64;
  return result;
}


// --- Function: sub_140005250 ---
_LIST_ENTRY *__fastcall sub_140005250(_BYTE *a1)
{
  int v1; // er11
  _BYTE *v2; // rax
  int v3; // er11
  struct _LIST_ENTRY *p_InMemoryOrderModuleList; // rsi
  struct _LIST_ENTRY *Flink; // r9
  _LIST_ENTRY *v6; // r10
  int v7; // er8
  __int64 i; // rax

  v1 = 0;
  if ( *a1 )
  {
    v2 = a1;
    do
    {
      ++v1;
      ++v2;
    }
    while ( *v2 );
  }
  v3 = v1 - 1;
  p_InMemoryOrderModuleList = &NtCurrentPeb()->Ldr->InMemoryOrderModuleList;
  Flink = p_InMemoryOrderModuleList->Flink;
  if ( p_InMemoryOrderModuleList->Flink == p_InMemoryOrderModuleList )
    return 0i64;
  while ( 1 )
  {
    v6 = Flink[5].Flink;
    if ( v6 )
    {
      v7 = 0;
      for ( i = 0i64; i < v3; ++i )
      {
        if ( *((unsigned __int16 *)&v6->Flink + i) != (char)a1[i] )
          break;
        ++v7;
      }
      if ( v7 == v3 )
        break;
    }
    Flink = Flink->Flink;
    if ( Flink == p_InMemoryOrderModuleList )
      return 0i64;
  }
  return Flink[2].Flink;
}


// --- Function: sub_140005300 ---
__int64 __fastcall sub_140005300(__int64 a1, int a2)
{
  unsigned __int64 v2; // r14
  char *v3; // rdi
  __int64 v4; // r8
  __int64 v6; // rdx
  __int64 v7; // rcx
  __int64 v8; // rbp
  unsigned __int64 v9; // rsi
  size_t v10; // rax
  void *v11; // rax
  size_t v12; // rcx
  char v14[3]; // [rsp+55h] [rbp-23h] BYREF

  v2 = 0i64;
  v3 = v14;
  LODWORD(v4) = a2;
  if ( a2 >= 0 )
  {
    do
    {
      --v3;
      v6 = (unsigned int)v4 / 0xA;
      v7 = (unsigned __int8)(4 * v6) + (unsigned int)v6;
      LOBYTE(v7) = 10 * v6;
      *v3 = (unsigned int)v4 % 0xA + 48;
      v4 = v6;
    }
    while ( (_DWORD)v6 );
  }
  else
  {
    LODWORD(v4) = -a2;
    do
    {
      --v3;
      v6 = (unsigned int)v4 / 0xA;
      v7 = (unsigned __int8)(4 * v6) + (unsigned int)v6;
      LOBYTE(v7) = 10 * v6;
      *v3 = (unsigned int)v4 % 0xA + 48;
      v4 = v6;
    }
    while ( (_DWORD)v6 );
    *--v3 = 45;
  }
  *(_OWORD *)a1 = 0i64;
  *(_QWORD *)(a1 + 16) = 0i64;
  *(_QWORD *)(a1 + 24) = 0i64;
  if ( v3 != v14 )
  {
    v8 = 0x7FFFFFFFFFFFFFFFi64;
    v9 = v14 - v3;
    if ( (unsigned __int64)(v14 - v3) > 0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_3(v7, v6, v4);
    if ( v9 <= 0xF )
    {
      *(_QWORD *)(a1 + 16) = v9;
      *(_QWORD *)(a1 + 24) = 15i64;
      sub_140029770(a1, v3, v14 - v3);
      *(_BYTE *)(v9 + a1) = 0;
      return a1;
    }
    if ( (v9 | 0xF) <= 0x7FFFFFFFFFFFFFFFi64 )
    {
      v8 = v9 | 0xF;
      if ( (v9 | 0xF) < 0x16 )
        v8 = 22i64;
      v12 = v8 + 1;
      if ( v8 == -1 )
        goto LABEL_22;
      if ( v12 < 0x1000 )
      {
        v2 = (unsigned __int64)operator new(v12);
LABEL_22:
        *(_QWORD *)a1 = v2;
        *(_QWORD *)(a1 + 16) = v9;
        *(_QWORD *)(a1 + 24) = v8;
        sub_140029770(v2, v3, v14 - v3);
        *(_BYTE *)(v2 + v9) = 0;
        return a1;
      }
      v10 = v8 + 40;
      if ( v8 + 40 <= (unsigned __int64)(v8 + 1) )
        sub_1400018C0();
    }
    else
    {
      v10 = 0x8000000000000027ui64;
    }
    v11 = operator new(v10);
    if ( !v11 )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    v2 = ((unsigned __int64)v11 + 39) & 0xFFFFFFFFFFFFFFE0ui64;
    *(_QWORD *)(v2 - 8) = v11;
    goto LABEL_22;
  }
  *(_QWORD *)(a1 + 24) = 15i64;
  *(_BYTE *)a1 = 0;
  return a1;
}


// --- Function: sub_1400054F0 ---
_QWORD *__fastcall sub_1400054F0(_QWORD *a1, _QWORD *a2, __int64 a3)
{
  _QWORD *v3; // r15
  unsigned __int64 v6; // rbx
  __int64 v7; // r13
  __int64 v8; // r12
  unsigned __int64 v9; // rsi
  _QWORD *v10; // rdi
  size_t v11; // rax
  void *v12; // rax
  size_t v13; // rcx
  _QWORD *result; // rax

  v3 = a2;
  v6 = -1i64;
  v7 = a2[2];
  do
    ++v6;
  while ( *(_BYTE *)(v6 + a3) );
  if ( 0x7FFFFFFFFFFFFFFFi64 - v7 < v6 )
    unknown_libname_3(0x7FFFFFFFFFFFFFFFi64, 0i64, a3);
  if ( a2[3] > 0xFui64 )
    v3 = (_QWORD *)*a2;
  v8 = v6 + v7;
  *(_OWORD *)a1 = 0i64;
  v9 = 15i64;
  a1[2] = 0i64;
  a1[3] = 0i64;
  v10 = a1;
  if ( v6 + v7 > 0xF )
  {
    v9 = v8 | 0xF;
    if ( (v8 | 0xFui64) > 0x7FFFFFFFFFFFFFFFi64 )
    {
      v9 = 0x7FFFFFFFFFFFFFFFi64;
      v11 = 0x8000000000000027ui64;
LABEL_9:
      v12 = operator new(v11);
      if ( !v12 )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v10 = (_QWORD *)(((unsigned __int64)v12 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
      *(v10 - 1) = v12;
      goto LABEL_19;
    }
    if ( v9 < 0x16 )
      v9 = 22i64;
    v13 = v9 + 1;
    if ( v9 == -1i64 )
    {
      v10 = 0i64;
    }
    else
    {
      if ( v13 >= 0x1000 )
      {
        v11 = v9 + 40;
        if ( v9 + 40 <= v9 + 1 )
          sub_1400018C0();
        goto LABEL_9;
      }
      v10 = operator new(v13);
    }
LABEL_19:
    *a1 = v10;
  }
  a1[2] = v8;
  a1[3] = v9;
  sub_140029770(v10, v3, v7);
  sub_140029770((char *)v10 + v7, a3, v6);
  result = a1;
  *((_BYTE *)v10 + v8) = 0;
  return result;
}


// --- Function: sub_140005670 ---
__int64 __fastcall sub_140005670(__int64 a1, __int64 a2)
{
  __int64 v3; // rax

  v3 = sub_140006800(a2, ")", 1i64);
  *(_OWORD *)a1 = 0i64;
  *(_QWORD *)(a1 + 16) = 0i64;
  *(_QWORD *)(a1 + 24) = 0i64;
  *(_OWORD *)a1 = *(_OWORD *)v3;
  *(_OWORD *)(a1 + 16) = *(_OWORD *)(v3 + 16);
  *(_QWORD *)(v3 + 16) = 0i64;
  *(_QWORD *)(v3 + 24) = 15i64;
  *(_BYTE *)v3 = 0;
  return a1;
}


// --- Function: sub_1400056D0 ---
__int64 __fastcall sub_1400056D0(__int64 a1, __int64 a2, __int64 a3)
{
  sub_140006890(a1, a2, a2, a3);
  return a1;
}


// --- Function: sub_1400056F0 ---
__int64 *__fastcall sub_1400056F0(__int64 a1, __int64 a2)
{
  char v3; // di
  __int64 v4; // r14
  __int64 v5; // rcx
  __int64 v6; // rdx
  __int64 v7; // rbx
  __int64 v8; // rbx
  __int64 v9; // rdx
  __int64 v10; // rax
  bool v11; // al
  __int64 *v12; // rax
  char v13; // dl
  __int64 v14; // rax
  int v15; // er8
  _QWORD *v16; // rcx
  int *v17; // rdx
  _QWORD *v18; // rcx
  _BYTE *v19; // rdx
  int v20; // eax
  __int64 v21; // rcx
  __int64 v22; // rcx
  unsigned int v23; // er8
  _QWORD *v24; // rcx
  int *v25; // rdx
  _QWORD *v26; // rcx
  _BYTE *v27; // rdx
  unsigned int v28; // eax
  __int64 v29; // rax
  int v30; // edx
  __int64 v31; // rdx
  __int64 v32; // rcx
  const char *v34; // rbx
  __m128i *v35; // rax
  char v36[16]; // [rsp+30h] [rbp-68h] BYREF
  _QWORD v37[6]; // [rsp+40h] [rbp-58h] BYREF

  v3 = 0;
  v4 = -1i64;
  do
    ++v4;
  while ( *(_BYTE *)(a2 + v4) );
  v5 = qword_140040980;
  v6 = *(int *)(qword_140040980 + 4);
  v7 = *(__int64 *)((char *)&qword_140040980 + v6 + 40);
  if ( v7 <= 0 || v7 <= v4 )
    v8 = 0i64;
  else
    v8 = v7 - v4;
  v9 = *(__int64 *)((char *)&qword_140040980 + v6 + 72);
  if ( v9 )
  {
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v9 + 8i64))(v9);
    v5 = qword_140040980;
  }
  v10 = *(int *)(v5 + 4);
  if ( *(_DWORD *)((char *)&qword_140040980 + v10 + 16) )
  {
    v11 = 0;
  }
  else
  {
    v12 = *(__int64 **)((char *)&qword_140040980 + v10 + 80);
    if ( !v12 || v12 == &qword_140040980 )
    {
      v11 = 1;
    }
    else
    {
      sub_140006A90(v12);
      v5 = qword_140040980;
      v11 = *(_DWORD *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4) + 16) == 0;
    }
  }
  if ( v11 )
  {
    if ( (*(_DWORD *)((_BYTE *)&qword_140040980 + *(int *)(v5 + 4) + 24) & 0x1C0) != 64 )
    {
      while ( v8 > 0 )
      {
        v14 = *(int *)(v5 + 4);
        v15 = *((unsigned __int8 *)&qword_140040980 + v14 + 88);
        v16 = *(_QWORD **)((char *)&qword_140040980 + v14 + 72);
        if ( *(_QWORD *)v16[8] && (v17 = (int *)v16[11], *v17 > 0) )
        {
          --*v17;
          v18 = (_QWORD *)v16[8];
          v19 = (_BYTE *)(*v18)++;
          *v19 = v15;
          v20 = v15;
        }
        else
        {
          v20 = (*(__int64 (__fastcall **)(_QWORD *, _QWORD))(*v16 + 24i64))(
                  v16,
                  *((unsigned __int8 *)&qword_140040980 + v14 + 88));
        }
        if ( v20 == -1 )
        {
          v13 = 4;
          v3 = 4;
          goto LABEL_37;
        }
        --v8;
        v5 = qword_140040980;
      }
    }
    v21 = *(__int64 *)((char *)&qword_140040980 + *(int *)(v5 + 4) + 72);
    if ( (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)v21 + 72i64))(v21, a2, v4) == v4 )
    {
      while ( v8 > 0 )
      {
        v22 = *(int *)(qword_140040980 + 4);
        v23 = *((unsigned __int8 *)&qword_140040980 + v22 + 88);
        v24 = *(_QWORD **)((char *)&qword_140040980 + v22 + 72);
        if ( *(_QWORD *)v24[8] && (v25 = (int *)v24[11], *v25 > 0) )
        {
          --*v25;
          v26 = (_QWORD *)v24[8];
          v27 = (_BYTE *)(*v26)++;
          *v27 = v23;
          v28 = v23;
        }
        else
        {
          v28 = (*(__int64 (__fastcall **)(_QWORD *, _QWORD))(*v24 + 24i64))(v24, v23);
        }
        if ( v28 == -1 )
        {
          v13 = 4;
          v3 = 4;
          goto LABEL_37;
        }
        --v8;
      }
      v13 = 4;
    }
    else
    {
      v13 = 4;
      v3 = 4;
    }
LABEL_37:
    *(__int64 *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4) + 40) = 0i64;
    v5 = qword_140040980;
  }
  else
  {
    v13 = 4;
    v3 = 4;
  }
  v29 = *(int *)(v5 + 4);
  if ( *(__int64 *)((char *)&qword_140040980 + v29 + 72) )
    v13 = 0;
  v30 = ((unsigned __int8)v3 | (unsigned __int8)(*((_BYTE *)&qword_140040980 + v29 + 16) | v13)) & 0x17;
  *(_DWORD *)((char *)&qword_140040980 + v29 + 16) = v30;
  v31 = *(_DWORD *)((_BYTE *)&qword_140040980 + v29 + 20) & (unsigned int)v30;
  if ( (_DWORD)v31 )
  {
    if ( (v31 & 4) != 0 )
    {
      v34 = "ios_base::badbit set";
    }
    else
    {
      v34 = "ios_base::failbit set";
      if ( (v31 & 2) == 0 )
        v34 = "ios_base::eofbit set";
    }
    v35 = (__m128i *)sub_140001AA0((__int64)v36, 1);
    sub_1400023E0(v37, (__int64)v34, v35);
    sub_14000BCB8(v37, &_TI5_AVfailure_ios_base_std__);
    JUMPOUT(0x1400059F6i64);
  }
  if ( !(unsigned __int8)j___uncaught_exception(v5, v31) )
    sub_1400071F0(&qword_140040980);
  v32 = *(__int64 *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4) + 72);
  if ( v32 )
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v32 + 16i64))(v32);
  return &qword_140040980;
}


// --- Function: sub_140005A00 ---
__int64 __fastcall sub_140005A00(__int64 a1, __int64 a2)
{
  unsigned __int8 v3; // al

  LOBYTE(a2) = 10;
  v3 = sub_140006DB0(a1 + *(int *)(*(_QWORD *)a1 + 4i64), a2);
  sub_140006BF0(a1, v3);
  sub_140006A90(a1);
  return a1;
}


// --- Function: sub_140005A40 ---
__int64 __fastcall sub_140005A40(__int64 a1, _QWORD *a2)
{
  _QWORD *v2; // rax

  v2 = a2;
  if ( a2[3] > 0xFui64 )
    v2 = (_QWORD *)*a2;
  return sub_140006050(a1, v2, a2[2]);
}


// --- Function: sub_140005A60 ---
void __fastcall sub_140005A60(__int64 a1)
{
  _QWORD *v2; // rcx

  v2 = *(_QWORD **)a1;
  if ( v2 )
  {
    if ( ((*(_QWORD *)(a1 + 16) - (_QWORD)v2) & 0xFFFFFFFFFFFFFFFCui64) >= 0x1000 )
    {
      if ( (unsigned __int64)v2 - *(v2 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v2 = (_QWORD *)*(v2 - 1);
    }
    sub_140009D20(v2);
    *(_QWORD *)a1 = 0i64;
    *(_QWORD *)(a1 + 8) = 0i64;
    *(_QWORD *)(a1 + 16) = 0i64;
  }
}


// --- Function: sub_140005AD0 ---
void __fastcall sub_140005AD0(__int64 a1)
{
  _QWORD *v2; // rcx

  v2 = *(_QWORD **)a1;
  if ( v2 )
  {
    if ( ((*(_QWORD *)(a1 + 16) - (_QWORD)v2) & 0xFFFFFFFFFFFFFFF0ui64) >= 0x1000 )
    {
      if ( (unsigned __int64)v2 - *(v2 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v2 = (_QWORD *)*(v2 - 1);
    }
    sub_140009D20(v2);
    *(_QWORD *)a1 = 0i64;
    *(_QWORD *)(a1 + 8) = 0i64;
    *(_QWORD *)(a1 + 16) = 0i64;
  }
}


// --- Function: sub_140005B40 ---
void __fastcall sub_140005B40(__int64 a1)
{
  _QWORD *v2; // rcx

  v2 = *(_QWORD **)a1;
  if ( v2 )
  {
    if ( ((*(_QWORD *)(a1 + 16) - (_QWORD)v2) & 0xFFFFFFFFFFFFFFF8ui64) >= 0x1000 )
    {
      if ( (unsigned __int64)v2 - *(v2 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v2 = (_QWORD *)*(v2 - 1);
    }
    sub_140009D20(v2);
    *(_QWORD *)a1 = 0i64;
    *(_QWORD *)(a1 + 8) = 0i64;
    *(_QWORD *)(a1 + 16) = 0i64;
  }
}


// --- Function: sub_140005BB0 ---
void __fastcall sub_140005BB0(__int64 a1)
{
  _QWORD *v2; // rcx

  v2 = *(_QWORD **)a1;
  if ( v2 )
  {
    if ( *(_QWORD *)(a1 + 16) - (_QWORD)v2 >= 0x1000ui64 )
    {
      if ( (unsigned __int64)v2 - *(v2 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v2 = (_QWORD *)*(v2 - 1);
    }
    sub_140009D20(v2);
    *(_QWORD *)a1 = 0i64;
    *(_QWORD *)(a1 + 8) = 0i64;
    *(_QWORD *)(a1 + 16) = 0i64;
  }
}


// --- Function: sub_140005C20 ---
_QWORD *__fastcall sub_140005C20(_QWORD *a1, unsigned __int64 a2)
{
  _QWORD *v2; // rbx
  unsigned __int64 v4; // rdi
  void *v5; // rax

  v2 = 0i64;
  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  if ( a2 )
  {
    if ( a2 > 0x1FFFFFFFFFFFFFFFi64 )
      unknown_libname_5();
    v4 = 8 * a2;
    if ( 8 * a2 )
    {
      if ( v4 < 0x1000 )
      {
        v2 = operator new(8 * a2);
      }
      else
      {
        if ( v4 + 39 <= v4 )
          sub_1400018C0();
        v5 = operator new(v4 + 39);
        if ( !v5 )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v2 = (_QWORD *)(((unsigned __int64)v5 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
        *(v2 - 1) = v5;
      }
    }
    *a1 = v2;
    a1[2] = &v2[v4 / 8];
    sub_140029E10(v2, 0i64, v4);
    a1[1] = &v2[v4 / 8];
  }
  return a1;
}


// --- Function: sub_140005CF0 ---
_QWORD *__fastcall sub_140005CF0(_QWORD *a1, __int64 *a2)
{
  _QWORD *v3; // rdi
  __int64 v4; // rbp
  __int64 v5; // rbx
  unsigned __int64 v6; // rsi
  size_t v7; // rsi
  void *v8; // rax

  v3 = 0i64;
  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  v4 = a2[1];
  v5 = *a2;
  v6 = (v4 - *a2) >> 5;
  if ( v6 )
  {
    if ( v6 > 0x7FFFFFFFFFFFFFFi64 )
      unknown_libname_5();
    v7 = 32 * v6;
    if ( v7 )
    {
      if ( v7 < 0x1000 )
      {
        v3 = operator new(v7);
      }
      else
      {
        if ( v7 + 39 <= v7 )
          sub_1400018C0();
        v8 = operator new(v7 + 39);
        if ( !v8 )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v3 = (_QWORD *)(((unsigned __int64)v8 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
        *(v3 - 1) = v8;
      }
    }
    *a1 = v3;
    a1[1] = v3;
    for ( a1[2] = &v3[v7 / 8]; v5 != v4; v5 += 32i64 )
    {
      sub_140005F20(v3, v5);
      v3 += 4;
    }
    sub_140006F40(v3, v3);
    a1[1] = v3;
  }
  return a1;
}


// --- Function: sub_140005E20 ---
__int64 __fastcall sub_140005E20(void **a1)
{
  void *v2; // rcx
  __int64 result; // rax

  v2 = *a1;
  if ( v2 )
    result = sub_140012D00(v2);
  *a1 = 0i64;
  return result;
}


// --- Function: sub_140005E50 ---
_QWORD *__fastcall sub_140005E50(_QWORD *a1)
{
  if ( a1[3] <= 0xFui64 )
    return a1;
  else
    return (_QWORD *)*a1;
}


// --- Function: sub_140005E60 ---
void __fastcall sub_140005E60(void *a1)
{
  unsigned __int64 v1; // rdx
  _QWORD *v3; // rcx

  v1 = *((_QWORD *)a1 + 3);
  if ( v1 > 0xF )
  {
    v3 = *(_QWORD **)a1;
    if ( v1 + 1 >= 0x1000 )
    {
      if ( (unsigned __int64)v3 - *(v3 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v3 = (_QWORD *)*(v3 - 1);
    }
    sub_140009D20(v3);
  }
  *((_QWORD *)a1 + 2) = 0i64;
  *((_QWORD *)a1 + 3) = 15i64;
  *(_BYTE *)a1 = 0;
}


// --- Function: sub_140005EE0 ---
__int64 __fastcall sub_140005EE0(__int64 a1, __int64 a2)
{
  __int64 v3; // r8

  *(_OWORD *)a1 = 0i64;
  *(_QWORD *)(a1 + 16) = 0i64;
  *(_QWORD *)(a1 + 24) = 0i64;
  v3 = -1i64;
  do
    ++v3;
  while ( *(_BYTE *)(a2 + v3) );
  sub_140006590(a1, a2, v3);
  return a1;
}


// --- Function: sub_140005F20 ---
__int64 __fastcall sub_140005F20(__int64 a1, __int64 a2, __int64 a3)
{
  _QWORD *v3; // rdi
  _OWORD *v5; // r14
  unsigned __int64 v6; // rbp
  __int64 v7; // rsi
  size_t v8; // rax
  void *v9; // rax
  size_t v10; // rcx

  v3 = 0i64;
  *(_OWORD *)a1 = 0i64;
  *(_QWORD *)(a1 + 16) = 0i64;
  *(_QWORD *)(a1 + 24) = 0i64;
  v5 = (_OWORD *)a2;
  if ( *(_QWORD *)(a2 + 24) > 0xFui64 )
    v5 = *(_OWORD **)a2;
  v6 = *(_QWORD *)(a2 + 16);
  v7 = 0x7FFFFFFFFFFFFFFFi64;
  if ( v6 > 0x7FFFFFFFFFFFFFFFi64 )
    unknown_libname_3(a1, a2, a3);
  if ( v6 > 0xF )
  {
    if ( (v6 | 0xF) <= 0x7FFFFFFFFFFFFFFFi64 )
    {
      v7 = v6 | 0xF;
      if ( (v6 | 0xF) < 0x16 )
        v7 = 22i64;
      v10 = v7 + 1;
      if ( v7 == -1 )
        goto LABEL_17;
      if ( v10 < 0x1000 )
      {
        v3 = operator new(v10);
LABEL_17:
        *(_QWORD *)a1 = v3;
        *(_QWORD *)(a1 + 16) = v6;
        *(_QWORD *)(a1 + 24) = v7;
        sub_140029770(v3, v5, v6 + 1);
        return a1;
      }
      v8 = v7 + 40;
      if ( v7 + 40 <= (unsigned __int64)(v7 + 1) )
        sub_1400018C0();
    }
    else
    {
      v8 = 0x8000000000000027ui64;
    }
    v9 = operator new(v8);
    if ( !v9 )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    v3 = (_QWORD *)(((unsigned __int64)v9 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
    *(v3 - 1) = v9;
    goto LABEL_17;
  }
  *(_QWORD *)(a1 + 16) = v6;
  *(_QWORD *)(a1 + 24) = 15i64;
  *(_OWORD *)a1 = *v5;
  return a1;
}


// --- Function: sub_140006050 ---
__int64 *__fastcall sub_140006050(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  int v5; // edi
  __int64 v6; // rcx
  __int64 v7; // rdx
  __int64 v8; // rbx
  unsigned __int64 v9; // rbx
  __int64 v10; // rdx
  __int64 v11; // rax
  bool v12; // al
  __int64 *v13; // rax
  _BYTE *v14; // rdx
  int v15; // esi
  __int64 v16; // rax
  int v17; // er8
  _QWORD *v18; // rcx
  int *v19; // rdx
  _QWORD *v20; // rcx
  int v21; // eax
  __int64 v22; // rcx
  unsigned int v23; // er8
  _QWORD *v24; // rcx
  int *v25; // rdx
  _QWORD *v26; // rcx
  unsigned int v27; // eax
  __int64 v28; // rcx
  bool v29; // zf
  __int64 v30; // rax
  int v31; // esi
  int v32; // esi
  __int64 v33; // rcx
  const char *v35; // rbx
  __m128i *v36; // rax
  char v37[16]; // [rsp+30h] [rbp-68h] BYREF
  _QWORD v38[6]; // [rsp+40h] [rbp-58h] BYREF

  v5 = 0;
  v6 = qword_140040980;
  v7 = *(int *)(qword_140040980 + 4);
  v8 = *(__int64 *)((char *)&qword_140040980 + v7 + 40);
  if ( v8 <= 0 || v8 <= a3 )
    v9 = 0i64;
  else
    v9 = v8 - a3;
  v10 = *(__int64 *)((char *)&qword_140040980 + v7 + 72);
  if ( v10 )
  {
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v10 + 8i64))(v10);
    v6 = qword_140040980;
  }
  v11 = *(int *)(v6 + 4);
  if ( *(_DWORD *)((char *)&qword_140040980 + v11 + 16) )
  {
    v12 = 0;
  }
  else
  {
    v13 = *(__int64 **)((char *)&qword_140040980 + v11 + 80);
    if ( !v13 || v13 == &qword_140040980 )
    {
      v12 = 1;
    }
    else
    {
      sub_140006A90(v13);
      v6 = qword_140040980;
      v12 = *(_DWORD *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4) + 16) == 0;
    }
  }
  v14 = (_BYTE *)v6;
  if ( v12 )
  {
    if ( (*(_DWORD *)((_BYTE *)&qword_140040980 + *(int *)(v6 + 4) + 24) & 0x1C0) != 64 )
    {
      while ( v9 )
      {
        v16 = *(int *)(v6 + 4);
        v17 = *((unsigned __int8 *)&qword_140040980 + v16 + 88);
        v18 = *(_QWORD **)((char *)&qword_140040980 + v16 + 72);
        if ( *(_QWORD *)v18[8] && (v19 = (int *)v18[11], *v19 > 0) )
        {
          --*v19;
          v20 = (_QWORD *)v18[8];
          v14 = (_BYTE *)(*v20)++;
          *v14 = v17;
          v21 = v17;
        }
        else
        {
          v21 = (*(__int64 (__fastcall **)(_QWORD *, _QWORD))(*v18 + 24i64))(
                  v18,
                  *((unsigned __int8 *)&qword_140040980 + v16 + 88));
        }
        if ( v21 == -1 )
        {
          v15 = 4;
          v5 = 4;
          goto LABEL_23;
        }
        --v9;
        v6 = qword_140040980;
      }
    }
    v28 = *(__int64 *)((char *)&qword_140040980 + *(int *)(v6 + 4) + 72);
    v29 = (*(__int64 (__fastcall **)(__int64, __int64, unsigned __int64))(*(_QWORD *)v28 + 72i64))(v28, a2, a3) == a3;
    v15 = 4;
    if ( v29 )
    {
LABEL_23:
      while ( v9 )
      {
        v22 = *(int *)(qword_140040980 + 4);
        v23 = *((unsigned __int8 *)&qword_140040980 + v22 + 88);
        v24 = *(_QWORD **)((char *)&qword_140040980 + v22 + 72);
        if ( *(_QWORD *)v24[8] && (v25 = (int *)v24[11], *v25 > 0) )
        {
          --*v25;
          v26 = (_QWORD *)v24[8];
          v14 = (_BYTE *)(*v26)++;
          *v14 = v23;
          v27 = v23;
        }
        else
        {
          v27 = (*(__int64 (__fastcall **)(_QWORD *, _QWORD))(*v24 + 24i64))(v24, v23);
        }
        if ( v27 == -1 )
        {
          v5 |= 4u;
          break;
        }
        --v9;
      }
    }
    else
    {
      v5 = 4;
    }
    *(__int64 *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4) + 40) = 0i64;
    v6 = qword_140040980;
  }
  else
  {
    v15 = 4;
    v5 = 4;
  }
  v30 = *(int *)(v6 + 4);
  if ( *(__int64 *)((char *)&qword_140040980 + v30 + 72) )
    v15 = 0;
  v31 = (*(_DWORD *)((char *)&qword_140040980 + v30 + 16) | v5 | v15) & 0x17;
  *(_DWORD *)((char *)&qword_140040980 + v30 + 16) = v31;
  v32 = *(_DWORD *)((_BYTE *)&qword_140040980 + v30 + 20) & v31;
  if ( v32 )
  {
    if ( (v32 & 4) != 0 )
    {
      v35 = "ios_base::badbit set";
    }
    else
    {
      v35 = "ios_base::failbit set";
      if ( (v32 & 2) == 0 )
        v35 = "ios_base::eofbit set";
    }
    v36 = (__m128i *)sub_140001AA0((__int64)v37, 1);
    sub_1400023E0(v38, (__int64)v35, v36);
    sub_14000BCB8(v38, &_TI5_AVfailure_ios_base_std__);
    JUMPOUT(0x14000634Di64);
  }
  if ( !(unsigned __int8)j___uncaught_exception(v6, v14) )
    sub_1400071F0(&qword_140040980);
  v33 = *(__int64 *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4) + 72);
  if ( v33 )
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v33 + 16i64))(v33);
  return &qword_140040980;
}


// --- Function: sub_140006350 ---
void __fastcall sub_140006350(void **a1, _BYTE *a2, __int64 a3, unsigned __int64 a4)
{
  _BYTE *v8; // rdi
  _BYTE *v9; // rbp
  _BYTE *v10; // rcx
  __int64 v11; // r12
  size_t v12; // rsi
  unsigned __int64 v13; // rcx
  unsigned __int64 v14; // rdx
  size_t v15; // rcx
  void *v16; // rax
  char *v17; // rdi
  __int64 v18; // r13
  __int64 v19; // r8
  void *v20; // rdx
  char *v21; // rcx
  void *v22; // rcx
  __int64 v23; // rsi
  _BYTE *v24; // rdi
  _BYTE *v25; // rdi
  _BYTE *v26; // [rsp+30h] [rbp-58h]
  __int64 v28; // [rsp+40h] [rbp-48h]

  v8 = *a1;
  v26 = *a1;
  v9 = a1[1];
  if ( a4 )
  {
    v10 = a1[2];
    if ( a4 > v10 - v9 )
    {
      v11 = v9 - v8;
      v12 = 0x7FFFFFFFFFFFFFFFi64;
      if ( a4 > 0x7FFFFFFFFFFFFFFFi64 - (v9 - v8) )
        unknown_libname_5();
      v28 = a4 + v11;
      v13 = v10 - v8;
      v14 = v13 >> 1;
      if ( v13 <= 0x7FFFFFFFFFFFFFFFi64 - (v13 >> 1) )
      {
        v12 = a4 + v11;
        if ( v14 + v13 >= a4 + v11 )
          v12 = v14 + v13;
        if ( !v12 )
        {
          v17 = 0i64;
          goto LABEL_16;
        }
        if ( v12 < 0x1000 )
        {
          v17 = (char *)operator new(v12);
          goto LABEL_16;
        }
        v15 = v12 + 39;
        if ( v12 + 39 <= v12 )
          sub_1400018C0();
      }
      else
      {
        v15 = 0x8000000000000026ui64;
      }
      v16 = operator new(v15);
      if ( !v16 )
        goto LABEL_30;
      v17 = (char *)(((unsigned __int64)v16 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
      *((_QWORD *)v17 - 1) = v16;
LABEL_16:
      v18 = a2 - v26;
      sub_140029770(&v17[a2 - v26], a3, a4);
      if ( a4 == 1 && a2 == v9 )
      {
        v19 = v11;
        v20 = v26;
        v21 = v17;
      }
      else
      {
        sub_140029770(v17, v26, v18);
        v21 = &v17[a4 + v18];
        v19 = v9 - a2;
        v20 = a2;
      }
      sub_140029770(v21, v20, v19);
      v22 = *a1;
      if ( !*a1 )
        goto LABEL_25;
      if ( (unsigned __int64)((_BYTE *)a1[2] - (_BYTE *)v22) < 0x1000 )
      {
LABEL_24:
        sub_140009D20(v22);
LABEL_25:
        *a1 = v17;
        a1[1] = &v17[v28];
        a1[2] = &v17[v12];
        return;
      }
      if ( (unsigned __int64)v22 - *((_QWORD *)v22 - 1) - 8 <= 0x1F )
      {
        v22 = (void *)*((_QWORD *)v22 - 1);
        goto LABEL_24;
      }
LABEL_30:
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    v23 = v9 - a2;
    if ( a4 >= v9 - a2 )
    {
      v25 = &a2[a4];
      sub_140029770(&a2[a4], a2, v9 - a2);
      a1[1] = &v25[v23];
      sub_140029770(a2, a3, a4);
    }
    else
    {
      v24 = &v9[-a4];
      sub_140029770(v9, &v9[-a4], a4);
      a1[1] = &v9[a4];
      sub_140029770(&v9[-(v24 - a2)], a2, v24 - a2);
      sub_140029770(a2, a3, a4);
    }
  }
}


// --- Function: sub_140006590 ---
__int64 __fastcall sub_140006590(_QWORD *a1, __int64 a2, unsigned __int64 a3)
{
  __int64 v3; // rbp
  __int64 result; // rax
  size_t v8; // rax
  void *v9; // rax
  _QWORD *v10; // rbx
  size_t v11; // rcx

  v3 = 0x7FFFFFFFFFFFFFFFi64;
  if ( a3 > 0x7FFFFFFFFFFFFFFFi64 )
    unknown_libname_3(a1, a2, a3);
  if ( a3 <= 0xF )
  {
    a1[2] = a3;
    a1[3] = 15i64;
    result = sub_140029770(a1, a2, a3);
    *((_BYTE *)a1 + a3) = 0;
    return result;
  }
  if ( (a3 | 0xF) > 0x7FFFFFFFFFFFFFFFi64 )
  {
    v8 = 0x8000000000000027ui64;
LABEL_6:
    v9 = operator new(v8);
    if ( !v9 )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    v10 = (_QWORD *)(((unsigned __int64)v9 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
    *(v10 - 1) = v9;
    goto LABEL_16;
  }
  v3 = a3 | 0xF;
  if ( (a3 | 0xF) < 0x16 )
    v3 = 22i64;
  v11 = v3 + 1;
  if ( v3 == -1 )
  {
    v10 = 0i64;
  }
  else
  {
    if ( v11 >= 0x1000 )
    {
      v8 = v3 + 40;
      if ( v3 + 40 <= (unsigned __int64)(v3 + 1) )
        sub_1400018C0();
      goto LABEL_6;
    }
    v10 = operator new(v11);
  }
LABEL_16:
  *a1 = v10;
  a1[2] = a3;
  a1[3] = v3;
  result = sub_140029770(v10, a2, a3);
  *((_BYTE *)v10 + a3) = 0;
  return result;
}


// --- Function: sub_1400066A0 ---
__int64 __fastcall sub_1400066A0(__int64 **a1, __int64 a2)
{
  __int64 result; // rax
  __int64 v4; // rcx

  if ( !(unsigned __int8)j___uncaught_exception(a1, a2) )
    sub_1400071F0(*a1);
  result = **a1;
  v4 = *(__int64 *)((char *)*a1 + *(int *)(result + 4) + 72);
  if ( v4 )
    return (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v4 + 16i64))(v4);
  return result;
}


// --- Function: sub_1400066E0 ---
__int64 __fastcall sub_1400066E0(__int64 a1, __int64 a2)
{
  __int64 v4; // rcx
  __int64 v5; // rcx
  bool v6; // al
  __int64 v7; // rcx

  *(_QWORD *)a1 = a2;
  v4 = *(_QWORD *)(*(int *)(*(_QWORD *)a2 + 4i64) + a2 + 72);
  if ( v4 )
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v4 + 8i64))(v4);
  v5 = *(int *)(*(_QWORD *)a2 + 4i64);
  if ( *(_DWORD *)(v5 + a2 + 16) )
  {
    v6 = 0;
  }
  else
  {
    v7 = *(_QWORD *)(v5 + a2 + 80);
    if ( !v7 || v7 == a2 )
    {
      v6 = 1;
    }
    else
    {
      sub_140006A90(v7);
      v6 = *(_DWORD *)(*(int *)(*(_QWORD *)a2 + 4i64) + a2 + 16) == 0;
    }
  }
  *(_BYTE *)(a1 + 8) = v6;
  return a1;
}


// --- Function: sub_140006760 ---
void __fastcall sub_140006760(_QWORD *a1)
{
  _QWORD *v2; // rcx
  _QWORD *v3; // rcx

  v2 = (_QWORD *)*a1;
  if ( v2 )
  {
    sub_140006F40(v2, a1[1]);
    v3 = (_QWORD *)*a1;
    if ( ((a1[2] - *a1) & 0xFFFFFFFFFFFFFFE0ui64) >= 0x1000 )
    {
      if ( (unsigned __int64)v3 - *(v3 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v3 = (_QWORD *)*(v3 - 1);
    }
    sub_140009D20(v3);
    *a1 = 0i64;
    a1[1] = 0i64;
    a1[2] = 0i64;
  }
}


// --- Function: sub_140006800 ---
__int64 __fastcall sub_140006800(_QWORD *a1, __int64 a2, unsigned __int64 a3)
{
  __int64 v5; // rcx
  unsigned __int64 v6; // r8
  _QWORD *v7; // rax
  char *v8; // rbx

  v5 = a1[2];
  v6 = a1[3];
  if ( a3 > v6 - v5 )
    return sub_140006FE0((_DWORD)a1, a3, 0, a2, a3);
  a1[2] = v5 + a3;
  v7 = a1;
  if ( v6 > 0xF )
    v7 = (_QWORD *)*a1;
  v8 = (char *)v7 + v5;
  sub_140029770((char *)v7 + v5, a2, a3);
  v8[a3] = 0;
  return (__int64)a1;
}


// --- Function: sub_140006890 ---
_QWORD *__fastcall sub_140006890(_QWORD *a1, __int64 a2, _QWORD *a3, _QWORD *a4)
{
  _QWORD *v4; // r14
  _QWORD *v6; // rsi
  unsigned __int64 v7; // r15
  _QWORD *v8; // rbx
  unsigned __int64 v9; // r12
  unsigned __int64 v10; // rdx
  unsigned __int64 v11; // rcx
  unsigned __int64 v12; // r13
  _QWORD *v13; // rax
  unsigned __int64 v14; // rcx
  __int64 v15; // rsi
  __int64 v16; // rbp
  size_t v17; // rax
  void *v18; // rax
  size_t v19; // rcx

  v4 = 0i64;
  *(_OWORD *)a1 = 0i64;
  a1[2] = 0i64;
  a1[3] = 0i64;
  v6 = a4;
  v7 = a3[2];
  v8 = a3;
  v9 = a4[2];
  v10 = a3[3];
  v11 = a4[3];
  v12 = v9 + v7;
  if ( v9 <= v10 - v7 && v11 <= v10 )
  {
    v13 = a1;
    *(_OWORD *)a1 = *(_OWORD *)a3;
    *((_OWORD *)a1 + 1) = *((_OWORD *)a3 + 1);
    a3[2] = 0i64;
    a3[3] = 15i64;
    *(_BYTE *)a3 = 0;
    if ( a1[3] > 0xFui64 )
      v13 = (_QWORD *)*a1;
    if ( a4[3] > 0xFui64 )
      v6 = (_QWORD *)*a4;
    sub_140029770((char *)v13 + v7, v6, v9 + 1);
    a1[2] = v12;
    return a1;
  }
  v14 = v11 - v9;
  if ( v7 <= v14 )
  {
    *(_OWORD *)a1 = *(_OWORD *)a4;
    *((_OWORD *)a1 + 1) = *((_OWORD *)a4 + 1);
    a4[2] = 0i64;
    a4[3] = 15i64;
    *(_BYTE *)a4 = 0;
    v15 = *a1;
    sub_140029770(*a1 + v7, *a1, v9 + 1);
    if ( v8[3] > 0xFui64 )
      v8 = (_QWORD *)*v8;
    sub_140029770(v15, v8, v7);
    a1[2] = v12;
    return a1;
  }
  v16 = 0x7FFFFFFFFFFFFFFFi64;
  if ( 0x7FFFFFFFFFFFFFFFi64 - v7 < v9 )
    unknown_libname_3(v14, v10, a3);
  if ( (v12 | 0xF) > 0x7FFFFFFFFFFFFFFFi64 )
  {
    v17 = 0x8000000000000027ui64;
LABEL_15:
    v18 = operator new(v17);
    if ( !v18 )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    v4 = (_QWORD *)(((unsigned __int64)v18 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
    *(v4 - 1) = v18;
    goto LABEL_24;
  }
  v16 = v12 | 0xF;
  if ( (v12 | 0xF) < 0x16 )
    v16 = 22i64;
  v19 = v16 + 1;
  if ( v16 == -1 )
    goto LABEL_24;
  if ( v19 >= 0x1000 )
  {
    v17 = v16 + 40;
    if ( v16 + 40 <= (unsigned __int64)(v16 + 1) )
      sub_1400018C0();
    goto LABEL_15;
  }
  v4 = operator new(v19);
LABEL_24:
  *a1 = v4;
  a1[2] = v12;
  a1[3] = v16;
  if ( v8[3] > 0xFui64 )
    v8 = (_QWORD *)*v8;
  sub_140029770(v4, v8, v7);
  if ( v6[3] > 0xFui64 )
    v6 = (_QWORD *)*v6;
  sub_140029770((char *)v4 + v7, v6, v9 + 1);
  return a1;
}


// --- Function: sub_140006A90 ---
__int64 __fastcall sub_140006A90(__int64 a1)
{
  __int64 v2; // rsi
  __int64 v3; // rdx
  __int64 v4; // rcx
  int v5; // eax
  char v6; // r8
  char v7; // dl
  int v8; // edx
  __int64 v9; // rcx
  const char *v11; // rbx
  __m128i *v12; // rax
  __int64 v13; // [rsp+28h] [rbp-60h] BYREF
  _QWORD v14[5]; // [rsp+38h] [rbp-50h] BYREF
  __int64 v15; // [rsp+60h] [rbp-28h] BYREF
  char v16; // [rsp+68h] [rbp-20h]

  v13 = a1;
  v2 = *(_QWORD *)(*(int *)(*(_QWORD *)a1 + 4i64) + a1 + 72);
  if ( v2 )
  {
    sub_1400066E0((__int64)&v15, a1);
    if ( v16 )
    {
      v5 = (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v2 + 104i64))(v2);
      v6 = 0;
      v7 = 4;
      if ( v5 == -1 )
        v6 = 4;
      v4 = *(int *)(*(_QWORD *)a1 + 4i64);
      if ( *(_QWORD *)(v4 + a1 + 72) )
        v7 = 0;
      v8 = ((unsigned __int8)v6 | (unsigned __int8)(*(_BYTE *)(v4 + a1 + 16) | v7)) & 0x17;
      *(_DWORD *)(v4 + a1 + 16) = v8;
      v3 = *(_DWORD *)(v4 + a1 + 20) & (unsigned int)v8;
      if ( (_DWORD)v3 )
      {
        if ( (v3 & 4) != 0 )
        {
          v11 = "ios_base::badbit set";
        }
        else
        {
          v11 = "ios_base::failbit set";
          if ( (v3 & 2) == 0 )
            v11 = "ios_base::eofbit set";
        }
        v12 = (__m128i *)sub_140001AA0((__int64)&v13, 1);
        sub_1400023E0(v14, (__int64)v11, v12);
        sub_14000BCB8(v14, &_TI5_AVfailure_ios_base_std__);
        JUMPOUT(0x140006BE6i64);
      }
    }
    if ( !(unsigned __int8)j___uncaught_exception(v4, v3) )
      sub_1400071F0(v15);
    v9 = *(_QWORD *)(*(int *)(*(_QWORD *)v15 + 4i64) + v15 + 72);
    if ( v9 )
      (*(void (__fastcall **)(__int64))(*(_QWORD *)v9 + 16i64))(v9);
  }
  return a1;
}


// --- Function: sub_140006BF0 ---
__int64 *__fastcall sub_140006BF0(__int64 *a1, unsigned __int8 a2)
{
  unsigned int v2; // esi
  __int64 v4; // rcx
  __int64 v5; // rcx
  __int64 v6; // rax
  bool v7; // al
  __int64 v8; // rax
  char v9; // dl
  char v10; // r8
  _QWORD *v11; // rcx
  unsigned int v12; // er9
  int *v13; // rax
  _QWORD *v14; // rcx
  _BYTE *v15; // rdx
  __int64 v16; // rcx
  int v17; // edx
  __int64 v18; // rdx
  __int64 v19; // rcx
  const char *v21; // rbx
  __m128i *v22; // rax
  char v23[16]; // [rsp+30h] [rbp-48h] BYREF
  _QWORD v24[6]; // [rsp+40h] [rbp-38h] BYREF

  v2 = a2;
  v4 = *(__int64 *)((char *)a1 + *(int *)(*a1 + 4) + 72);
  if ( v4 )
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v4 + 8i64))(v4);
  v5 = *a1;
  v6 = *(int *)(*a1 + 4);
  if ( *(_DWORD *)((char *)a1 + v6 + 16) )
  {
    v7 = 0;
  }
  else
  {
    v8 = *(__int64 *)((char *)a1 + v6 + 80);
    if ( !v8 || (__int64 *)v8 == a1 )
    {
      v7 = 1;
    }
    else
    {
      sub_140006A90(v8);
      v5 = *a1;
      v7 = *(_DWORD *)((char *)a1 + *(int *)(*a1 + 4) + 16) == 0;
    }
  }
  if ( v7 )
  {
    v11 = *(_QWORD **)((char *)a1 + *(int *)(v5 + 4) + 72);
    v12 = v2;
    if ( *(_QWORD *)v11[8] && (v13 = (int *)v11[11], *v13 > 0) )
    {
      --*v13;
      v14 = (_QWORD *)v11[8];
      v15 = (_BYTE *)(*v14)++;
      *v15 = v2;
    }
    else
    {
      v12 = (*(__int64 (__fastcall **)(_QWORD *, _QWORD))(*v11 + 24i64))(v11, v2);
    }
    v10 = 0;
    v9 = 4;
    if ( v12 == -1 )
      v10 = 4;
  }
  else
  {
    v9 = 4;
    v10 = 4;
  }
  v16 = *(int *)(*a1 + 4);
  if ( *(__int64 *)((char *)a1 + v16 + 72) )
    v9 = 0;
  v17 = ((unsigned __int8)v10 | (unsigned __int8)(*((_BYTE *)a1 + v16 + 16) | v9)) & 0x17;
  *(_DWORD *)((char *)a1 + v16 + 16) = v17;
  v18 = *(_DWORD *)((_BYTE *)a1 + v16 + 20) & (unsigned int)v17;
  if ( (_DWORD)v18 )
  {
    if ( (v18 & 4) != 0 )
    {
      v21 = "ios_base::badbit set";
    }
    else
    {
      v21 = "ios_base::failbit set";
      if ( (v18 & 2) == 0 )
        v21 = "ios_base::eofbit set";
    }
    v22 = (__m128i *)sub_140001AA0((__int64)v23, 1);
    sub_1400023E0(v24, (__int64)v21, v22);
    sub_14000BCB8(v24, &_TI5_AVfailure_ios_base_std__);
    __debugbreak();
  }
  if ( !(unsigned __int8)j___uncaught_exception(v16, v18) )
    sub_1400071F0(a1);
  v19 = *(__int64 *)((char *)a1 + *(int *)(*a1 + 4) + 72);
  if ( v19 )
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v19 + 16i64))(v19);
  return a1;
}


// --- Function: sub_140006DB0 ---
__int64 __fastcall sub_140006DB0(__int64 a1, unsigned __int8 a2)
{
  __int64 v3; // r14
  __int64 v4; // rbp
  unsigned __int64 v5; // rsi
  __int64 v6; // rdi
  __int64 v7; // rbx
  __int64 v8; // rax
  unsigned __int8 v9; // bl
  void (__fastcall ***v10)(_QWORD, __int64); // rax
  __int64 v12; // [rsp+20h] [rbp-48h] BYREF
  char v13[8]; // [rsp+28h] [rbp-40h] BYREF
  __int64 v14; // [rsp+30h] [rbp-38h]
  char v15[4]; // [rsp+38h] [rbp-30h] BYREF
  char v16[4]; // [rsp+3Ch] [rbp-2Ch] BYREF

  v3 = *(_QWORD *)(*(_QWORD *)(a1 + 64) + 8i64);
  v14 = v3;
  (*(void (__fastcall **)(__int64))(*(_QWORD *)v3 + 8i64))(v3);
  std::_Lockit::_Lockit((std::_Lockit *)v16, 0);
  v4 = qword_140041E48;
  v12 = qword_140041E48;
  v5 = qword_140040918;
  if ( !qword_140040918 )
  {
    std::_Lockit::_Lockit((std::_Lockit *)v15, 0);
    if ( qword_140040918 == v5 )
      qword_140040918 = ++dword_140040900;
    std::_Lockit::~_Lockit((std::_Lockit *)v15);
    v5 = qword_140040918;
  }
  v6 = 8 * v5;
  if ( v5 >= *(_QWORD *)(v3 + 24) )
  {
    v7 = 0i64;
  }
  else
  {
    v7 = *(_QWORD *)(v6 + *(_QWORD *)(v3 + 16));
    if ( v7 )
      goto LABEL_17;
  }
  if ( !*(_BYTE *)(v3 + 36) )
  {
LABEL_12:
    if ( v7 )
      goto LABEL_17;
    goto LABEL_13;
  }
  v8 = sub_1400077FC();
  if ( v5 < *(_QWORD *)(v8 + 24) )
  {
    v7 = *(_QWORD *)(v6 + *(_QWORD *)(v8 + 16));
    goto LABEL_12;
  }
LABEL_13:
  if ( v4 )
  {
    v7 = v4;
  }
  else
  {
    if ( sub_1400020D0(&v12, (__int64)v13) == -1 )
      sub_140001EC0();
    v7 = v12;
    sub_1400077C0(v12);
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v7 + 8i64))(v7);
    qword_140041E48 = v7;
  }
LABEL_17:
  std::_Lockit::~_Lockit((std::_Lockit *)v16);
  v9 = (*(__int64 (__fastcall **)(__int64, _QWORD))(*(_QWORD *)v7 + 64i64))(v7, a2);
  v10 = (void (__fastcall ***)(_QWORD, __int64))(*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v3 + 16i64))(v3);
  if ( v10 )
    (**v10)(v10, 1i64);
  return v9;
}


// --- Function: sub_140006F40 ---
void __fastcall sub_140006F40(__int64 a1, __int64 a2)
{
  __int64 v3; // rbx
  unsigned __int64 v4; // rdx
  _QWORD *v5; // rcx

  if ( a1 != a2 )
  {
    v3 = a1;
    do
    {
      v4 = *(_QWORD *)(v3 + 24);
      if ( v4 > 0xF )
      {
        v5 = *(_QWORD **)v3;
        if ( v4 + 1 >= 0x1000 )
        {
          if ( (unsigned __int64)v5 - *(v5 - 1) - 8 > 0x1F )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          v5 = (_QWORD *)*(v5 - 1);
        }
        sub_140009D20(v5);
      }
      *(_QWORD *)(v3 + 16) = 0i64;
      *(_QWORD *)(v3 + 24) = 15i64;
      *(_BYTE *)v3 = 0;
      v3 += 32i64;
    }
    while ( v3 != a2 );
  }
}


// --- Function: sub_140006FE0 ---
_QWORD *__fastcall sub_140006FE0(_QWORD *a1, unsigned __int64 a2, __int64 a3, __int64 a4, __int64 a5)
{
  __int64 v5; // r12
  __int64 v6; // rbx
  __int64 v9; // rbp
  unsigned __int64 v10; // rdx
  unsigned __int64 v11; // r15
  unsigned __int64 v12; // rcx
  size_t v13; // rcx
  _QWORD *v14; // rdi
  size_t v15; // rax
  void *v16; // rax
  char *v17; // r14
  _QWORD *v18; // rbx

  v5 = a1[2];
  v6 = 0x7FFFFFFFFFFFFFFFi64;
  if ( 0x7FFFFFFFFFFFFFFFi64 - v5 < a2 )
    unknown_libname_3(a1, a2, a3);
  v9 = a2 + v5;
  v10 = (a2 + v5) | 0xF;
  v11 = a1[3];
  if ( v10 > 0x7FFFFFFFFFFFFFFFi64 || (v12 = v11 >> 1, v11 > 0x7FFFFFFFFFFFFFFFi64 - (v11 >> 1)) )
  {
    v15 = 0x8000000000000027ui64;
  }
  else
  {
    v6 = v10;
    if ( v10 < v11 + v12 )
      v6 = v11 + v12;
    v13 = v6 + 1;
    if ( v6 == -1 )
    {
      v14 = 0i64;
      goto LABEL_15;
    }
    if ( v13 < 0x1000 )
    {
      v14 = operator new(v13);
      goto LABEL_15;
    }
    v15 = v6 + 40;
    if ( v6 + 40 <= (unsigned __int64)(v6 + 1) )
      sub_1400018C0();
  }
  v16 = operator new(v15);
  if ( !v16 )
    goto LABEL_22;
  v14 = (_QWORD *)(((unsigned __int64)v16 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
  *(v14 - 1) = v16;
LABEL_15:
  a1[2] = v9;
  v17 = (char *)v14 + v5;
  a1[3] = v6;
  if ( v11 <= 0xF )
  {
    sub_140029770(v14, a1, v5);
    sub_140029770((char *)v14 + v5, a4, a5);
    v17[a5] = 0;
    goto LABEL_21;
  }
  v18 = (_QWORD *)*a1;
  sub_140029770(v14, *a1, v5);
  sub_140029770((char *)v14 + v5, a4, a5);
  v17[a5] = 0;
  if ( v11 + 1 >= 0x1000 )
  {
    if ( (unsigned __int64)v18 - *(v18 - 1) - 8 <= 0x1F )
    {
      v18 = (_QWORD *)*(v18 - 1);
      goto LABEL_19;
    }
LABEL_22:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
LABEL_19:
  sub_140009D20(v18);
LABEL_21:
  *a1 = v14;
  return a1;
}


// --- Function: sub_1400071B0 ---
__int64 __fastcall sub_1400071B0(__int64 **a1)
{
  __int64 result; // rax
  __int64 v2; // rcx

  result = **a1;
  v2 = *(__int64 *)((char *)*a1 + *(int *)(result + 4) + 72);
  if ( v2 )
    return (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v2 + 16i64))(v2);
  return result;
}


// --- Function: sub_1400071F0 ---
__int64 __fastcall sub_1400071F0(__int64 *a1)
{
  __int64 result; // rax
  __int64 v3; // rdx
  __int64 v4; // rcx
  int v5; // eax
  int v6; // eax
  const char *v7; // rbx
  __m128i *v8; // rax
  char v9[16]; // [rsp+20h] [rbp-48h] BYREF
  _QWORD v10[7]; // [rsp+30h] [rbp-38h] BYREF

  result = *a1;
  v3 = *(int *)(*a1 + 4);
  if ( !*(_DWORD *)((char *)a1 + v3 + 16) && (*((_BYTE *)a1 + v3 + 24) & 2) != 0 )
  {
    result = (*(__int64 (__fastcall **)(_QWORD))(**(_QWORD **)((char *)a1 + v3 + 72) + 104i64))(*(__int64 *)((char *)a1 + v3 + 72));
    if ( (_DWORD)result == -1 )
    {
      v4 = *(int *)(*a1 + 4);
      v5 = 4;
      if ( *(__int64 *)((char *)a1 + v4 + 72) )
        v5 = 0;
      v6 = (*(_DWORD *)((char *)a1 + v4 + 16) | v5) & 0x13 | 4;
      *(_DWORD *)((char *)a1 + v4 + 16) = v6;
      result = *(_DWORD *)((_BYTE *)a1 + v4 + 20) & (unsigned int)v6;
      if ( (_DWORD)result )
      {
        if ( (result & 4) != 0 )
        {
          v7 = "ios_base::badbit set";
        }
        else
        {
          v7 = "ios_base::failbit set";
          if ( (result & 2) == 0 )
            v7 = "ios_base::eofbit set";
        }
        v8 = (__m128i *)sub_140001AA0((__int64)v9, 1);
        sub_1400023E0(v10, (__int64)v7, v8);
        sub_14000BCB8(v10, &_TI5_AVfailure_ios_base_std__);
        JUMPOUT(0x14000729Fi64);
      }
    }
  }
  return result;
}


// --- Function: sub_1400072C0 ---
unsigned __int64 __fastcall sub_1400072C0(unsigned __int64 a1)
{
  void *v1; // rax
  void *v2; // rcx
  unsigned __int64 result; // rax

  if ( a1 + 39 <= a1 )
    sub_1400018C0();
  v1 = operator new(a1 + 39);
  v2 = v1;
  if ( !v1 )
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  result = ((unsigned __int64)v1 + 39) & 0xFFFFFFFFFFFFFFE0ui64;
  *(_QWORD *)(result - 8) = v2;
  return result;
}


// --- Function: sub_140007400 ---
_QWORD *__fastcall sub_140007400(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad allocation";
  *a1 = &std::bad_alloc::`vftable';
  return a1;
}


// --- Function: sub_140007424 ---
__int64 __fastcall sub_140007424(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::invalid_argument::`vftable';
  return a1;
}


// --- Function: sub_140007460 ---
__int64 __fastcall sub_140007460(__int64 a1, __int64 a2)
{
  __int64 v4; // [rsp+20h] [rbp-18h] BYREF
  char v5; // [rsp+28h] [rbp-10h]

  v5 = 1;
  v4 = a2;
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(&v4);
  *(_QWORD *)a1 = &std::invalid_argument::`vftable';
  return a1;
}


// --- Function: sub_1400074A8 ---
__int64 __fastcall sub_1400074A8(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::length_error::`vftable';
  return a1;
}


// --- Function: sub_1400074E4 ---
__int64 __fastcall sub_1400074E4(__int64 a1, __int64 a2)
{
  __int64 v4; // [rsp+20h] [rbp-18h] BYREF
  char v5; // [rsp+28h] [rbp-10h]

  v5 = 1;
  v4 = a2;
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(&v4);
  *(_QWORD *)a1 = &std::length_error::`vftable';
  return a1;
}


// --- Function: sub_14000752C ---
__int64 __fastcall sub_14000752C(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::logic_error::`vftable';
  return a1;
}


// --- Function: sub_140007568 ---
__int64 __fastcall sub_140007568(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(a2 + 8);
  *(_QWORD *)a1 = &std::out_of_range::`vftable';
  return a1;
}


// --- Function: sub_1400075A4 ---
__int64 __fastcall sub_1400075A4(__int64 a1, __int64 a2)
{
  __int64 v4; // [rsp+20h] [rbp-18h] BYREF
  char v5; // [rsp+28h] [rbp-10h]

  v5 = 1;
  v4 = a2;
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(&v4);
  *(_QWORD *)a1 = &std::out_of_range::`vftable';
  return a1;
}


// --- Function: sub_1400075EC ---
__int64 __fastcall sub_1400075EC(__int64 a1, __int64 a2)
{
  __int64 v4; // [rsp+20h] [rbp-18h] BYREF
  char v5; // [rsp+28h] [rbp-10h]

  v5 = 1;
  v4 = a2;
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80(&v4);
  *(_QWORD *)a1 = &std::runtime_error::`vftable';
  return a1;
}


// --- Function: sub_140007634 ---
void __noreturn sub_140007634()
{
  _QWORD v0[5]; // [rsp+20h] [rbp-28h] BYREF

  sub_140007400(v0);
  sub_14000BCB8(v0, &_TI2_AVbad_alloc_std__);
  __debugbreak();
}


// --- Function: sub_140007654 ---
void __fastcall __noreturn sub_140007654(__int64 a1)
{
  char v1[40]; // [rsp+20h] [rbp-28h] BYREF

  sub_140007460((__int64)v1, a1);
  sub_14000BCB8(v1, &_TI3_AVinvalid_argument_std__);
  JUMPOUT(0x140007676i64);
}


// --- Function: sub_140007678 ---
void __fastcall __noreturn sub_140007678(__int64 a1)
{
  char v1[40]; // [rsp+20h] [rbp-28h] BYREF

  sub_1400074E4((__int64)v1, a1);
  sub_14000BCB8(v1, &_TI3_AVlength_error_std__);
  JUMPOUT(0x14000769Ai64);
}


// --- Function: sub_14000769C ---
void __fastcall __noreturn sub_14000769C(__int64 a1)
{
  char v1[40]; // [rsp+20h] [rbp-28h] BYREF

  sub_1400075A4((__int64)v1, a1);
  sub_14000BCB8(v1, &_TI3_AVout_of_range_std__);
  JUMPOUT(0x1400076BEi64);
}


// --- Function: sub_1400076C0 ---
void __fastcall __noreturn sub_1400076C0(__int64 a1)
{
  char v1[40]; // [rsp+20h] [rbp-28h] BYREF

  sub_1400075EC((__int64)v1, a1);
  sub_14000BCB8(v1, &_TI2_AVruntime_error_std__);
  JUMPOUT(0x1400076E2i64);
}


// --- Function: sub_1400076E4 ---
void **__fastcall sub_1400076E4(void **a1, _BYTE *a2)
{
  _BYTE *v4; // rcx
  _BYTE *i; // rax
  size_t v6; // rsi
  void *v7; // rax

  v4 = *a1;
  if ( v4 != a2 )
  {
    if ( v4 )
      sub_140012D00(v4);
    *a1 = 0i64;
    if ( a2 )
    {
      for ( i = a2; *i; ++i )
        ;
      v6 = i - a2 + 1;
      v7 = j__malloc_base(v6);
      *a1 = v7;
      if ( v7 )
        sub_140029770(v7, a2, v6);
    }
  }
  return a1;
}


// --- Function: sub_1400077C0 ---
LPVOID __fastcall sub_1400077C0(__int64 a1)
{
  _QWORD *v2; // rdx
  LPVOID result; // rax

  v2 = j__malloc_base(0x10ui64);
  if ( !v2 )
    sub_140007634();
  result = lpMem;
  *v2 = lpMem;
  v2[1] = a1;
  lpMem = v2;
  return result;
}


// --- Function: sub_1400077FC ---
__int64 sub_1400077FC()
{
  return qword_140040958;
}


// --- Function: sub_140007804 ---
struct std::locale::_Locimp *__fastcall sub_140007804(char a1)
{
  struct std::locale::_Locimp *v2; // rbx
  char v4; // [rsp+30h] [rbp+8h] BYREF

  std::_Lockit::_Lockit((std::_Lockit *)&v4, 0);
  v2 = (struct std::locale::_Locimp *)qword_140040958;
  if ( !qword_140040958 )
  {
    v2 = std::locale::_Locimp::_New_Locimp(0);
    std::locale::_Setgloballocale(v2);
    *((_DWORD *)v2 + 8) = 63;
    sub_1400076E4((void **)v2 + 5, byte_14002C4FC);
    (*(void (__fastcall **)(struct std::locale::_Locimp *))(*(_QWORD *)v2 + 8i64))(v2);
    qword_140040938 = (__int64)v2;
    qword_140040908 = (__int64)v2;
  }
  if ( a1 )
    (*(void (__fastcall **)(struct std::locale::_Locimp *))(*(_QWORD *)v2 + 8i64))(v2);
  std::_Lockit::~_Lockit((std::_Lockit *)&v4);
  return v2;
}


// --- Function: sub_1400078A0 ---
void __fastcall sub_1400078A0(__int64 a1)
{
  __int64 v2; // rdi
  __int64 v3; // rcx
  void (__fastcall ***v4)(_QWORD, __int64); // rax
  char v5; // [rsp+30h] [rbp+8h] BYREF

  std::_Lockit::_Lockit((std::_Lockit *)&v5, 0);
  v2 = *(_QWORD *)(a1 + 24);
  while ( v2 )
  {
    --v2;
    v3 = *(_QWORD *)(*(_QWORD *)(a1 + 16) + 8 * v2);
    if ( v3 )
    {
      v4 = (void (__fastcall ***)(_QWORD, __int64))(*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v3 + 16i64))(v3);
      if ( v4 )
        (**v4)(v4, 1i64);
    }
  }
  sub_140012D00(*(LPVOID *)(a1 + 16));
  std::_Lockit::~_Lockit((std::_Lockit *)&v5);
}


// --- Function: sub_140007A84 ---
void sub_140007A84(void)
{
  char v0; // [rsp+30h] [rbp+8h] BYREF

  std::_Lockit::_Lockit((std::_Lockit *)&v0, 0);
  Deletegloballocale(&qword_140040958);
  qword_140040958 = 0i64;
  std::_Lockit::~_Lockit((std::_Lockit *)&v0);
}


// --- Function: j___uncaught_exception ---
// attributes: thunk
__int64 __fastcall j___uncaught_exception(__int64 a1, __int64 a2)
{
  return _uncaught_exception(a1, a2);
}


// --- Function: sub_140007AC4 ---
_QWORD *__fastcall sub_140007AC4(_QWORD *a1, unsigned __int64 a2, __int64 a3, char a4)
{
  __int64 v4; // r14
  __int64 v5; // rsi
  unsigned __int64 v8; // r15
  __int64 v9; // r12
  unsigned __int64 v10; // rcx
  unsigned __int64 v11; // rdx
  size_t v12; // rcx
  _BYTE *v13; // rdi
  _BYTE *v14; // rax
  _QWORD *v15; // rsi

  v4 = a1[2];
  v5 = 0x7FFFFFFFFFFFFFFFi64;
  if ( 0x7FFFFFFFFFFFFFFFi64 - v4 < a2 )
    unknown_libname_3(a1, a2, a3);
  v8 = a1[3];
  v9 = v4 + a2;
  v10 = (v4 + a2) | 0xF;
  if ( v10 <= 0x7FFFFFFFFFFFFFFFi64 && (v11 = v8 >> 1, v8 <= 0x7FFFFFFFFFFFFFFFi64 - (v8 >> 1)) )
  {
    v5 = v10;
    if ( v10 < v8 + v11 )
      v5 = v8 + v11;
    v12 = v5 + 1;
    if ( v5 == -1 )
    {
      v13 = 0i64;
      goto LABEL_13;
    }
    if ( v12 < 0x1000 )
    {
      v14 = operator new(v12);
      goto LABEL_12;
    }
  }
  else
  {
    v12 = 0x8000000000000000ui64;
  }
  v14 = (_BYTE *)sub_1400072C0(v12);
LABEL_12:
  v13 = v14;
LABEL_13:
  a1[2] = v9;
  a1[3] = v5;
  if ( v8 <= 0xF )
  {
    sub_140029770(v13, a1, v4);
    v13[v4] = a4;
    v13[v4 + 1] = 0;
  }
  else
  {
    v15 = (_QWORD *)*a1;
    sub_140029770(v13, *a1, v4);
    v13[v4] = a4;
    v13[v4 + 1] = 0;
    if ( v8 + 1 >= 0x1000 )
    {
      if ( (unsigned __int64)v15 - *(v15 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v15 = (_QWORD *)*(v15 - 1);
    }
    sub_140009D20(v15);
  }
  *a1 = v13;
  return a1;
}


// --- Function: sub_140007CB4 ---
__int64 __fastcall sub_140007CB4(__int64 a1)
{
  __int64 v2; // rsi
  unsigned __int64 v3; // rdi
  __int64 v4; // rcx
  __int64 v5; // r14
  __int64 v6; // rbx
  __int64 v7; // rax
  __int64 v9; // [rsp+50h] [rbp+8h] BYREF
  char v10; // [rsp+58h] [rbp+10h] BYREF
  __int64 v11; // [rsp+60h] [rbp+18h] BYREF

  std::_Lockit::_Lockit((std::_Lockit *)&v10, 0);
  v2 = qword_140040A90;
  v11 = qword_140040A90;
  v3 = qword_140040A88;
  if ( !qword_140040A88 )
  {
    std::_Lockit::_Lockit((std::_Lockit *)&v9, 0);
    if ( qword_140040A88 == v3 )
      qword_140040A88 = ++dword_140040900;
    std::_Lockit::~_Lockit((std::_Lockit *)&v9);
    v3 = qword_140040A88;
  }
  v4 = *(_QWORD *)(a1 + 8);
  v5 = 8 * v3;
  if ( v3 >= *(_QWORD *)(v4 + 24) )
  {
    v6 = 0i64;
  }
  else
  {
    v6 = *(_QWORD *)(v5 + *(_QWORD *)(v4 + 16));
    if ( v6 )
      goto LABEL_17;
  }
  if ( !*(_BYTE *)(v4 + 36) )
    goto LABEL_12;
  v7 = sub_1400077FC();
  if ( v3 < *(_QWORD *)(v7 + 24) )
  {
    v6 = *(_QWORD *)(v5 + *(_QWORD *)(v7 + 16));
LABEL_12:
    if ( v6 )
      goto LABEL_17;
  }
  if ( v2 )
  {
    v6 = v2;
  }
  else
  {
    if ( sub_1400083B0(&v11, a1) == -1 )
      sub_140001EC0();
    v6 = v11;
    v9 = v11;
    sub_1400077C0(v11);
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v6 + 8i64))(v6);
    qword_140040A90 = v6;
  }
LABEL_17:
  std::_Lockit::~_Lockit((std::_Lockit *)&v10);
  return v6;
}


// --- Function: sub_140007DCC ---
__int64 __fastcall sub_140007DCC(__int64 a1, __int64 a2, __int64 a3, int a4)
{
  if ( a4 )
  {
    *(_QWORD *)a1 = &unk_14002C640;
    *(_QWORD *)(a1 + 24) = 0i64;
    *(_QWORD *)(a1 + 32) = 0i64;
    *(_DWORD *)(a1 + 40) = 0;
    *(_QWORD *)(a1 + 48) = 0i64;
    *(_QWORD *)(a1 + 56) = 0i64;
    *(_QWORD *)(a1 + 64) = 0i64;
    *(_QWORD *)(a1 + 72) = 0i64;
    *(_QWORD *)(a1 + 80) = 0i64;
    *(_QWORD *)(a1 + 16) = &std::ios::`vftable';
    *(_QWORD *)(a1 + 88) = 0i64;
    *(_QWORD *)(a1 + 96) = 0i64;
    *(_BYTE *)(a1 + 104) = 0;
  }
  *(_QWORD *)(*(int *)(*(_QWORD *)a1 + 4i64) + a1) = &std::ostream::`vftable';
  *(_DWORD *)(*(int *)(*(_QWORD *)a1 + 4i64) + a1 - 4) = *(_DWORD *)(*(_QWORD *)a1 + 4i64) - 16;
  sub_140008818((struct std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64)));
  return a1;
}


// --- Function: sub_140007E6C ---
__int64 __fastcall sub_140007E6C(__int64 a1)
{
  _QWORD *v2; // rsi
  _QWORD *v3; // r14
  _QWORD *v4; // r15
  _QWORD *v5; // rbp
  _DWORD *v6; // r12
  _DWORD *v7; // r13
  _QWORD *v8; // rdi

  *(_QWORD *)a1 = &std::streambuf::`vftable';
  v2 = (_QWORD *)(a1 + 8);
  *(_QWORD *)(a1 + 8) = 0i64;
  v3 = (_QWORD *)(a1 + 16);
  *(_QWORD *)(a1 + 16) = 0i64;
  *(_QWORD *)(a1 + 24) = 0i64;
  *(_QWORD *)(a1 + 32) = 0i64;
  v4 = (_QWORD *)(a1 + 40);
  *(_QWORD *)(a1 + 40) = 0i64;
  v5 = (_QWORD *)(a1 + 48);
  *(_QWORD *)(a1 + 48) = 0i64;
  *(_QWORD *)(a1 + 56) = 0i64;
  *(_QWORD *)(a1 + 64) = 0i64;
  v6 = (_DWORD *)(a1 + 72);
  *(_DWORD *)(a1 + 72) = 0;
  v7 = (_DWORD *)(a1 + 76);
  *(_DWORD *)(a1 + 76) = 0;
  *(_QWORD *)(a1 + 80) = 0i64;
  *(_QWORD *)(a1 + 88) = 0i64;
  v8 = operator new(0x10ui64);
  if ( v8 )
    v8[1] = sub_140007804(1);
  else
    v8 = 0i64;
  *(_QWORD *)(a1 + 96) = v8;
  *(_QWORD *)(a1 + 24) = v2;
  *(_QWORD *)(a1 + 32) = v3;
  *(_QWORD *)(a1 + 56) = v4;
  *(_QWORD *)(a1 + 64) = v5;
  *(_QWORD *)(a1 + 80) = v6;
  *(_QWORD *)(a1 + 88) = v7;
  *v3 = 0i64;
  *v5 = 0i64;
  *v7 = 0;
  *v2 = 0i64;
  *v4 = 0i64;
  *v6 = 0;
  return a1;
}


// --- Function: sub_140007F54 ---
void **__fastcall sub_140007F54(__int64 a1)
{
  _QWORD *v2; // r8
  __int64 v3; // rdx
  __int64 v4; // rcx
  void **result; // rax
  _QWORD *v6; // rbx
  __int64 v7; // rcx
  void (__fastcall ***v8)(_QWORD, __int64); // rax

  *(_QWORD *)a1 = &std::filebuf::`vftable';
  if ( *(_QWORD *)(a1 + 128) )
  {
    v2 = *(_QWORD **)(a1 + 24);
    if ( *v2 == a1 + 112 )
    {
      v3 = *(_QWORD *)(a1 + 144);
      v4 = *(_QWORD *)(a1 + 136);
      *v2 = v4;
      **(_QWORD **)(a1 + 56) = v4;
      **(_DWORD **)(a1 + 80) = v3 - v4;
    }
  }
  if ( *(_BYTE *)(a1 + 124) )
    sub_140008710(a1);
  result = &std::streambuf::`vftable';
  *(_QWORD *)a1 = &std::streambuf::`vftable';
  v6 = *(_QWORD **)(a1 + 96);
  if ( v6 )
  {
    v7 = v6[1];
    if ( v7 )
    {
      v8 = (void (__fastcall ***)(_QWORD, __int64))(*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v7 + 16i64))(v7);
      if ( v8 )
        (**v8)(v8, 1i64);
    }
    return (void **)sub_140009D20(v6);
  }
  return result;
}


// --- Function: sub_140008020 ---
__int64 __fastcall sub_140008020(__int64 a1)
{
  return sub_1400080A0(a1 - *(int *)(a1 - 4));
}


// --- Function: sub_14000802C ---
LPVOID __fastcall sub_14000802C(LPVOID lpMem, char a2)
{
  sub_140007F54((__int64)lpMem);
  if ( (a2 & 1) != 0 )
    sub_140009D20(lpMem);
  return lpMem;
}


// --- Function: sub_1400080A0 ---
char *__fastcall sub_1400080A0(std::ios_base *a1, char a2)
{
  char *v3; // rdi
  __int64 v4; // r8

  v3 = (char *)a1 - 16;
  *(_QWORD *)((char *)a1 + *(int *)(*((_QWORD *)a1 - 2) + 4i64) - 16) = &std::ostream::`vftable';
  v4 = *(int *)(*((_QWORD *)a1 - 2) + 4i64);
  *(_DWORD *)((char *)a1 + v4 - 20) = v4 - 16;
  *(_QWORD *)a1 = &std::ios_base::`vftable';
  sub_1400098DC(a1);
  if ( (a2 & 1) != 0 )
    sub_140009D20(v3);
  return v3;
}


// --- Function: sub_140008104 ---
_QWORD *__fastcall sub_140008104(_QWORD *lpMem, char a2)
{
  _QWORD *v2; // rdi
  __int64 v5; // rcx
  void (__fastcall ***v6)(_QWORD, __int64); // rax

  v2 = (_QWORD *)lpMem[12];
  *lpMem = &std::streambuf::`vftable';
  if ( v2 )
  {
    v5 = v2[1];
    if ( v5 )
    {
      v6 = (void (__fastcall ***)(_QWORD, __int64))(*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v5 + 16i64))(v5);
      if ( v6 )
        (**v6)(v6, 1i64);
    }
    sub_140009D20(v2);
  }
  if ( (a2 & 1) != 0 )
    sub_140009D20(lpMem);
  return lpMem;
}


// --- Function: sub_140008190 ---
_QWORD *__fastcall sub_140008190(_QWORD *a1, char a2)
{
  *a1 = &std::_Facet_base::`vftable';
  if ( (a2 & 1) != 0 )
    sub_140009D20(a1);
  return a1;
}


// --- Function: sub_1400082D4 ---
_QWORD *__fastcall sub_1400082D4(_QWORD *a1, __int64 a2, unsigned __int64 a3)
{
  _QWORD *v3; // rsi
  unsigned __int64 v4; // r9
  __int64 v5; // r14
  _QWORD *v7; // rax
  _QWORD *v8; // rdi
  __int64 v9; // rbp
  _QWORD *result; // rax

  v3 = a1 + 2;
  v4 = a3;
  v5 = a1[2];
  if ( v5 - a2 < a3 )
    v4 = a1[2] - a2;
  v7 = a1;
  if ( a1[3] > 0xFui64 )
    v7 = (_QWORD *)*a1;
  v8 = a1 + 2;
  v9 = v5 - v4;
  sub_140029770((char *)v7 + a2, (char *)v7 + a2 + v4, v5 - v4 - a2 + 1);
  if ( v5 != v9 )
    v8 = v3;
  result = a1;
  *v8 = v9;
  return result;
}


// --- Function: sub_1400083B0 ---
__int64 __fastcall sub_1400083B0(_QWORD *a1, __int64 a2)
{
  char v4; // si
  _DWORD *v5; // rbx
  __int64 v6; // rax
  const char *v7; // rdx
  char v9[112]; // [rsp+20h] [rbp-78h] BYREF

  v4 = 0;
  if ( a1 && !*a1 )
  {
    v5 = operator new(0x10ui64);
    if ( v5 )
    {
      v6 = *(_QWORD *)(a2 + 8);
      if ( v6 )
      {
        v7 = *(const char **)(v6 + 40);
        if ( !v7 )
          v7 = (const char *)(v6 + 48);
      }
      else
      {
        v7 = byte_140039420;
      }
      std::_Locinfo::_Locinfo((std::_Locinfo *)v9, v7);
      v4 = 1;
      v5[2] = 0;
      *(_QWORD *)v5 = &std::codecvt<char,char,_Mbstatet>::`vftable';
    }
    else
    {
      v5 = 0i64;
    }
    *a1 = v5;
    if ( (v4 & 1) != 0 )
      sub_140001FD0((std::_Lockit *)v9);
  }
  return 2i64;
}


// --- Function: sub_14000846C ---
__int64 __fastcall sub_14000846C(__int64 a1, FILE *a2, int a3)
{
  _QWORD *v3; // r10
  _QWORD *v4; // r9
  bool v6; // zf
  _QWORD *v8; // r8
  _DWORD *v9; // rdx
  _DWORD *v10; // rax
  _QWORD *v11; // rcx
  char **v12; // rax
  char **v13; // rax
  int *v14; // rax
  __int64 result; // rax
  char **v16; // [rsp+30h] [rbp+8h] BYREF
  char **v17; // [rsp+38h] [rbp+10h] BYREF
  int *v18; // [rsp+48h] [rbp+20h] BYREF

  *(_BYTE *)(a1 + 113) = 0;
  v3 = (_QWORD *)(a1 + 8);
  *(_QWORD *)(a1 + 24) = a1 + 8;
  v4 = (_QWORD *)(a1 + 40);
  *(_QWORD *)(a1 + 56) = a1 + 40;
  v6 = a3 == 1;
  v8 = (_QWORD *)(a1 + 16);
  *(_QWORD *)(a1 + 32) = a1 + 16;
  *(_BYTE *)(a1 + 124) = v6;
  v9 = (_DWORD *)(a1 + 72);
  *(_QWORD *)(a1 + 80) = a1 + 72;
  v10 = (_DWORD *)(a1 + 76);
  *(_QWORD *)(a1 + 88) = a1 + 76;
  v11 = (_QWORD *)(a1 + 48);
  *(_QWORD *)(a1 + 64) = v11;
  *v8 = 0i64;
  *v11 = 0i64;
  *v10 = 0;
  *v3 = 0i64;
  *v4 = 0i64;
  *v9 = 0;
  if ( a2 )
  {
    v16 = 0i64;
    v17 = 0i64;
    v18 = 0i64;
    get_stream_buffer_pointers(a2, &v16, &v17, &v18);
    v12 = v16;
    *(_QWORD *)(a1 + 24) = v16;
    *(_QWORD *)(a1 + 32) = v12;
    v13 = v17;
    *(_QWORD *)(a1 + 56) = v17;
    *(_QWORD *)(a1 + 64) = v13;
    v14 = v18;
    *(_QWORD *)(a1 + 80) = v18;
    *(_QWORD *)(a1 + 88) = v14;
  }
  *(_QWORD *)(a1 + 128) = a2;
  result = qword_140040A98;
  *(_QWORD *)(a1 + 116) = qword_140040A98;
  *(_QWORD *)(a1 + 104) = 0i64;
  return result;
}


// --- Function: sub_140008564 ---
struct std::locale::_Locimp *__fastcall sub_140008564(__int64 a1)
{
  struct std::locale::_Locimp *result; // rax
  struct std::locale::_Locimp *v3; // rdi

  *(_QWORD *)(a1 + 64) = 0i64;
  *(_QWORD *)(a1 + 8) = 0i64;
  *(_DWORD *)(a1 + 20) = 0;
  *(_DWORD *)(a1 + 24) = 513;
  *(_QWORD *)(a1 + 32) = 6i64;
  *(_QWORD *)(a1 + 40) = 0i64;
  *(_QWORD *)(a1 + 48) = 0i64;
  *(_QWORD *)(a1 + 56) = 0i64;
  sub_1400086A4(a1, 0i64);
  result = (struct std::locale::_Locimp *)operator new(0x10ui64);
  v3 = result;
  if ( result )
  {
    result = sub_140007804(1);
    *((_QWORD *)v3 + 1) = result;
  }
  else
  {
    v3 = 0i64;
  }
  *(_QWORD *)(a1 + 64) = v3;
  return result;
}


// --- Function: _guard_check_icall_nop ---
void guard_check_icall_nop()
{
  ;
}


// --- Function: sub_1400086A4 ---
void __fastcall sub_1400086A4(__int64 a1, char a2)
{
  int v2; // edx
  int v3; // edx
  const char *v4; // rbx
  __m128i *v5; // rax
  char v6[16]; // [rsp+20h] [rbp-48h] BYREF
  _QWORD v7[7]; // [rsp+30h] [rbp-38h] BYREF

  v2 = a2 & 0x17;
  *(_DWORD *)(a1 + 16) = v2;
  v3 = *(_DWORD *)(a1 + 20) & v2;
  if ( v3 )
  {
    if ( (v3 & 4) != 0 )
    {
      v4 = "ios_base::badbit set";
    }
    else
    {
      v4 = "ios_base::failbit set";
      if ( (v3 & 2) == 0 )
        v4 = "ios_base::eofbit set";
    }
    v5 = (__m128i *)sub_140001AA0((__int64)v6, 1);
    sub_1400023E0(v7, (__int64)v4, v5);
    sub_14000BCB8(v7, &_TI5_AVfailure_ios_base_std__);
    JUMPOUT(0x14000870Ei64);
  }
}


// --- Function: sub_140008710 ---
__int64 __fastcall sub_140008710(__int64 a1)
{
  __int64 v1; // rsi
  _QWORD *v3; // r8
  __int64 v4; // rdx
  __int64 v5; // rcx
  __int64 v6; // rbx

  v1 = 0i64;
  if ( *(_QWORD *)(a1 + 128) )
  {
    v3 = *(_QWORD **)(a1 + 24);
    if ( *v3 == a1 + 112 )
    {
      v4 = *(_QWORD *)(a1 + 144);
      v5 = *(_QWORD *)(a1 + 136);
      *v3 = v5;
      **(_QWORD **)(a1 + 56) = v5;
      **(_DWORD **)(a1 + 80) = v4 - v5;
    }
    v6 = a1 & -(__int64)((unsigned __int8)std::filebuf::_Endwrite(a1) != 0);
    if ( !(unsigned int)sub_14001324C(*(_QWORD *)(a1 + 128)) )
      v1 = v6;
  }
  sub_14000846C(a1, 0i64, 2);
  return v1;
}


// --- Function: sub_1400087A0 ---
char sub_1400087A0()
{
  return 1;
}


// --- Function: sub_1400087F4 ---
__int64 __fastcall sub_1400087F4(__int64 a1, __int64 a2)
{
  __int64 v3; // rax

  v3 = sub_140007CB4(a2);
  return unknown_libname_9(a1, v3);
}


// --- Function: sub_140008818 ---
void __fastcall sub_140008818(struct std::ios_base *a1, __int64 a2, char a3)
{
  char v6; // al
  bool v7; // zf
  int v8; // eax
  const char *v9; // rbx
  __m128i *v10; // rax
  char v11[16]; // [rsp+20h] [rbp-48h] BYREF
  _QWORD v12[7]; // [rsp+30h] [rbp-38h] BYREF

  sub_140008564((__int64)a1);
  *((_QWORD *)a1 + 9) = a2;
  *((_QWORD *)a1 + 10) = 0i64;
  v6 = sub_140006DB0((__int64)a1, 0x20u);
  v7 = *((_QWORD *)a1 + 9) == 0i64;
  *((_BYTE *)a1 + 88) = v6;
  if ( v7 )
  {
    *((_DWORD *)a1 + 4) &= 0x13u;
    *((_DWORD *)a1 + 4) |= 4u;
    v8 = *((_DWORD *)a1 + 5) & *((_DWORD *)a1 + 4);
    if ( v8 )
    {
      if ( (v8 & 4) != 0 )
      {
        v9 = "ios_base::badbit set";
      }
      else
      {
        v9 = "ios_base::failbit set";
        if ( (v8 & 2) == 0 )
          v9 = "ios_base::eofbit set";
      }
      v10 = (__m128i *)sub_140001AA0((__int64)v11, 1);
      sub_1400023E0(v12, (__int64)v9, v10);
      sub_14000BCB8(v12, &_TI5_AVfailure_ios_base_std__);
      __debugbreak();
    }
  }
  if ( a3 )
    std::ios_base::_Addstd(a1);
}


// --- Function: sub_140008B28 ---
_QWORD *__fastcall sub_140008B28(_QWORD *a1, char a2, __int64 a3)
{
  unsigned __int64 v3; // rdi
  _QWORD *v4; // rbx
  _QWORD *result; // rax
  char v6; // [rsp+30h] [rbp+8h]

  v3 = a1[2];
  v4 = a1;
  if ( v3 >= a1[3] )
  {
    LOBYTE(a3) = v6;
    return sub_140007AC4(a1, 1ui64, a3, a2);
  }
  else
  {
    a1[2] = v3 + 1;
    if ( a1[3] > 0xFui64 )
      v4 = (_QWORD *)*a1;
    *((_BYTE *)v4 + v3) = a2;
    *((_BYTE *)v4 + v3 + 1) = 0;
  }
  return result;
}


// --- Function: sub_140008BE4 ---
fpos_t *__fastcall sub_140008BE4(__int64 a1, fpos_t *a2, __int64 a3, unsigned int a4)
{
  __int64 v4; // r14
  __int64 v6; // rsi
  _QWORD *v9; // rax
  __int64 v10; // rcx
  __int64 v11; // rdx
  fpos_t v12; // rcx
  fpos_t Position; // [rsp+40h] [rbp+8h] BYREF

  v4 = a1 + 112;
  v6 = a3;
  if ( **(_QWORD **)(a1 + 56) == a1 + 112 && a4 == 1 && !*(_QWORD *)(a1 + 104) )
    v6 = a3 - 1;
  if ( !*(_QWORD *)(a1 + 128)
    || !(unsigned __int8)std::filebuf::_Endwrite(a1)
    || (v6 || a4 != 1) && (unsigned int)sub_14001407C(*(_QWORD *)(a1 + 128), v6, a4)
    || fgetpos(*(FILE **)(a1 + 128), &Position) )
  {
    *a2 = -1i64;
    a2[1] = 0i64;
    a2[2] = 0i64;
  }
  else
  {
    v9 = *(_QWORD **)(a1 + 24);
    if ( *v9 == v4 )
    {
      v10 = *(_QWORD *)(a1 + 136);
      v11 = *(_QWORD *)(a1 + 144);
      *v9 = v10;
      **(_QWORD **)(a1 + 56) = v10;
      **(_DWORD **)(a1 + 80) = v11 - v10;
    }
    v12 = *(_QWORD *)(a1 + 116);
    *a2 = Position;
    a2[2] = v12;
    a2[1] = 0i64;
  }
  return a2;
}


// --- Function: sub_140008CDC ---
_QWORD *__fastcall sub_140008CDC(__int64 a1, _QWORD *a2)
{
  *a2 = -1i64;
  a2[1] = 0i64;
  a2[2] = 0i64;
  return a2;
}


// --- Function: sub_140008CF8 ---
fpos_t *__fastcall sub_140008CF8(__int64 a1, fpos_t *a2, _QWORD *a3)
{
  bool v5; // zf
  _QWORD *v7; // r8
  __int64 v8; // rcx
  __int64 v9; // rdx
  fpos_t v10; // rcx
  fpos_t Position; // [rsp+30h] [rbp+8h] BYREF

  v5 = *(_QWORD *)(a1 + 128) == 0i64;
  Position = *a3 + a3[1];
  if ( v5 || !(unsigned __int8)std::filebuf::_Endwrite(a1) || fsetpos(*(FILE **)(a1 + 128), &Position) )
  {
    *a2 = -1i64;
    a2[1] = 0i64;
    a2[2] = 0i64;
  }
  else
  {
    v7 = *(_QWORD **)(a1 + 24);
    *(_QWORD *)(a1 + 116) = a3[2];
    if ( *v7 == a1 + 112 )
    {
      v8 = *(_QWORD *)(a1 + 136);
      v9 = *(_QWORD *)(a1 + 144);
      *v7 = v8;
      **(_QWORD **)(a1 + 56) = v8;
      **(_DWORD **)(a1 + 80) = v9 - v8;
    }
    v10 = *(_QWORD *)(a1 + 116);
    *a2 = Position;
    a2[2] = v10;
    a2[1] = 0i64;
  }
  return a2;
}


// --- Function: sub_140008E10 ---
__int64 __fastcall sub_140008E10(__int64 a1)
{
  return a1;
}


// --- Function: sub_140008E14 ---
__int64 sub_140008E14()
{
  return 0i64;
}


// --- Function: sub_140008E18 ---
__int64 __fastcall sub_140008E18(_QWORD *a1)
{
  int v1; // ebx

  v1 = 0;
  if ( !a1[16] || (*(unsigned int (__fastcall **)(_QWORD *, __int64))(*a1 + 24i64))(a1, 0xFFFFFFFFi64) == -1 )
    return 0i64;
  LOBYTE(v1) = (int)sub_14001366C(a1[16]) >= 0;
  return (unsigned int)(v1 - 1);
}


// --- Function: sub_140009128 ---
__int64 __fastcall sub_140009128(__int64 a1, __int64 a2, __int64 a3)
{
  unsigned __int64 v7; // rbp
  __int64 v8; // rdx
  int v9; // ecx
  __int64 v10; // rbx
  _QWORD *v11; // r8
  __int64 v12; // rcx
  __int64 v13; // rdx
  __int64 v14; // rax

  if ( a3 <= 0 )
    return 0i64;
  if ( *(_QWORD *)(a1 + 104) )
    return sub_140009258();
  v7 = a3;
  v8 = **(_QWORD **)(a1 + 56);
  if ( v8 )
    v9 = **(_DWORD **)(a1 + 80);
  else
    v9 = 0;
  if ( v9 )
  {
    v10 = a3;
    if ( v9 < (unsigned __int64)a3 )
      v10 = v9;
    sub_140029770(a2, v8, v10);
    a2 += v10;
    v7 = a3 - v10;
    **(_DWORD **)(a1 + 80) -= v10;
    **(_QWORD **)(a1 + 56) += (int)v10;
  }
  if ( *(_QWORD *)(a1 + 128) )
  {
    v11 = *(_QWORD **)(a1 + 24);
    if ( *v11 == a1 + 112 )
    {
      v12 = *(_QWORD *)(a1 + 136);
      v13 = *(_QWORD *)(a1 + 144);
      *v11 = v12;
      **(_QWORD **)(a1 + 56) = v12;
      **(_DWORD **)(a1 + 80) = v13 - v12;
    }
    while ( v7 > 0xFFF )
    {
      v14 = sub_140013CF8(a2, 1i64, 4095i64, *(_QWORD *)(a1 + 128));
      a2 += v14;
      v7 -= v14;
      if ( v14 != 4095 )
        return a3 - v7;
    }
    if ( v7 )
      v7 -= sub_140013CF8(a2, 1i64, v7, *(_QWORD *)(a1 + 128));
  }
  return a3 - v7;
}


// --- Function: sub_140009258 ---
__int64 __fastcall sub_140009258(_QWORD **a1, _BYTE *a2, __int64 a3)
{
  __int64 i; // rbx
  int **v7; // r15
  __int64 v8; // rdx
  int v9; // ecx
  __int64 v10; // rbp
  int v11; // eax

  for ( i = a3; i > 0; a2 += v10 )
  {
    v7 = (int **)(a1 + 10);
    v8 = *a1[7];
    if ( v8 )
      v9 = **v7;
    else
      v9 = 0;
    if ( v9 <= 0 )
    {
      v11 = ((__int64 (__fastcall *)(_QWORD **))(*a1)[7])(a1);
      if ( v11 == -1 )
        return a3 - i;
      *a2 = v11;
      --i;
      v10 = 1i64;
    }
    else
    {
      v10 = i;
      if ( i >= v9 )
        v10 = v9;
      sub_140029770(a2, v8, v10);
      i -= v10;
      **v7 -= v10;
      *a1[7] += (int)v10;
    }
  }
  return a3 - i;
}


// --- Function: sub_14000931C ---
__int64 __fastcall sub_14000931C(__int64 a1, __int64 a2, __int64 a3)
{
  __int64 v3; // rbx
  __int64 v4; // rbp
  __int64 v8; // r9
  int v9; // ecx
  __int64 v10; // r15

  v3 = a3;
  v4 = a2;
  if ( *(_QWORD *)(a1 + 104) )
    return sub_1400093DC();
  v8 = **(_QWORD **)(a1 + 64);
  if ( v8 )
    v9 = **(_DWORD **)(a1 + 88);
  else
    v9 = 0;
  v10 = v9;
  if ( a3 > 0 )
  {
    if ( v9 <= 0 )
      goto LABEL_16;
    if ( a3 < v9 )
      v10 = a3;
    sub_140029770(v8, a2, v10);
    v3 -= v10;
    v4 += v10;
    **(_DWORD **)(a1 + 88) -= v10;
    **(_QWORD **)(a1 + 64) += (int)v10;
    if ( v3 > 0 )
    {
LABEL_16:
      if ( *(_QWORD *)(a1 + 128) )
        v3 -= sub_140014484(v4, 1i64, v3);
    }
  }
  return a3 - v3;
}


// --- Function: sub_1400093DC ---
__int64 __fastcall sub_1400093DC(_QWORD **a1, unsigned __int8 *a2, __int64 a3)
{
  __int64 i; // rbx
  int **v7; // r15
  __int64 v8; // r9
  int v9; // ecx
  __int64 v10; // rbp

  for ( i = a3; i > 0; a2 += v10 )
  {
    v7 = (int **)(a1 + 11);
    v8 = *a1[8];
    if ( v8 )
      v9 = **v7;
    else
      v9 = 0;
    if ( v9 <= 0 )
    {
      if ( ((unsigned int (__fastcall *)(_QWORD **, _QWORD))(*a1)[3])(a1, *a2) == -1 )
        return a3 - i;
      --i;
      v10 = 1i64;
    }
    else
    {
      v10 = i;
      if ( i >= v9 )
        v10 = v9;
      sub_140029770(v8, a2, v10);
      i -= v10;
      **v7 -= v10;
      *a1[8] += (int)v10;
    }
  }
  return a3 - i;
}


// --- Function: sub_1400094CC ---
__int64 __fastcall sub_1400094CC(__int64 a1)
{
  _OWORD *v2; // rax
  _OWORD *v3; // rdi
  const unsigned __int16 *v4; // rax
  __int64 v5; // rcx
  __int128 v6; // xmm1
  wchar_t *v7; // rcx

  *(_DWORD *)a1 = __lc_codepage_func();
  v2 = j__calloc_base(0x100ui64, 2ui64);
  *(_QWORD *)(a1 + 8) = v2;
  v3 = v2;
  if ( v2 )
  {
    v4 = _pctype_func();
    v5 = 4i64;
    do
    {
      *v3 = *(_OWORD *)v4;
      v3[1] = *((_OWORD *)v4 + 1);
      v3[2] = *((_OWORD *)v4 + 2);
      v3[3] = *((_OWORD *)v4 + 3);
      v3[4] = *((_OWORD *)v4 + 4);
      v3[5] = *((_OWORD *)v4 + 5);
      v3[6] = *((_OWORD *)v4 + 6);
      v3 += 8;
      v6 = *((_OWORD *)v4 + 7);
      v4 += 64;
      *(v3 - 1) = v6;
      --v5;
    }
    while ( v5 );
    *(_DWORD *)(a1 + 16) = 1;
  }
  else
  {
    *(_QWORD *)(a1 + 8) = _pctype_func();
    *(_DWORD *)(a1 + 16) = 0;
  }
  v7 = __lc_locale_name_func()[1];
  *(_QWORD *)(a1 + 24) = v7;
  if ( v7 )
    *(_QWORD *)(a1 + 24) = sub_140015130();
  return a1;
}


// --- Function: sub_140009594 ---
__int64 __fastcall sub_140009594(int a1, __int64 a2)
{
  __int64 v2; // rbx
  const WCHAR *v4; // rsi
  unsigned int CodePage; // ebp
  __int64 result; // rax
  unsigned __int8 v7; // ch
  int v8; // edx
  int v9; // edi
  int v10; // eax
  bool v11; // zf
  char String; // [rsp+68h] [rbp+10h] BYREF
  char v13; // [rsp+69h] [rbp+11h]
  char v14; // [rsp+6Ah] [rbp+12h]
  WCHAR DestStr; // [rsp+70h] [rbp+18h] BYREF

  v2 = a1;
  if ( a2 )
  {
    v4 = *(const WCHAR **)(a2 + 24);
    CodePage = *(_DWORD *)a2;
  }
  else
  {
    v4 = __lc_locale_name_func()[2];
    CodePage = __lc_codepage_func();
  }
  if ( !v4 )
  {
    result = (unsigned int)(v2 + 32);
    if ( (unsigned int)(v2 - 65) > 0x19 )
      return (unsigned int)v2;
    return result;
  }
  if ( (unsigned int)v2 < 0x100 )
  {
    if ( !a2 )
    {
      if ( (unsigned int)sub_1400149E0((unsigned int)v2) )
        goto LABEL_17;
      return (unsigned int)v2;
    }
    v7 = BYTE1(v2);
    if ( (*(_BYTE *)(*(_QWORD *)(a2 + 8) + 2 * v2) & 1) == 0 )
      return (unsigned int)v2;
LABEL_13:
    v8 = *(unsigned __int16 *)(*(_QWORD *)(a2 + 8) + 2i64 * v7) >> 15;
    v9 = (int)v2 >> 8;
    goto LABEL_14;
  }
  v7 = BYTE1(v2);
  if ( a2 )
    goto LABEL_13;
LABEL_17:
  v9 = (int)v2 >> 8;
  v8 = _pctype_func()[BYTE1(v2)] & 0x8000;
LABEL_14:
  if ( v8 )
  {
    String = v9;
    v13 = v2;
    v14 = 0;
  }
  else
  {
    String = v2;
    v13 = 0;
  }
  v10 = sub_1400099DC(v4, 0x100u, &String, &DestStr, 3, CodePage, 1);
  if ( !v10 )
    return (unsigned int)v2;
  v11 = v10 == 1;
  result = (unsigned __int8)DestStr;
  if ( !v11 )
    return HIBYTE(DestStr) | ((unsigned __int8)DestStr << 8);
  return result;
}


// --- Function: sub_1400096C4 ---
__int64 __fastcall sub_1400096C4(int a1, __int64 a2)
{
  __int64 v2; // rbx
  const WCHAR *v4; // rbp
  unsigned int CodePage; // er14
  __int64 result; // rax
  unsigned __int8 v7; // ch
  int v8; // edx
  int v9; // edi
  int v10; // eax
  bool v11; // zf
  char String; // [rsp+68h] [rbp+10h] BYREF
  char v13; // [rsp+69h] [rbp+11h]
  char v14; // [rsp+6Ah] [rbp+12h]
  WCHAR DestStr; // [rsp+70h] [rbp+18h] BYREF

  v2 = a1;
  if ( a2 )
  {
    v4 = *(const WCHAR **)(a2 + 24);
    CodePage = *(_DWORD *)a2;
  }
  else
  {
    v4 = __lc_locale_name_func()[2];
    CodePage = __lc_codepage_func();
  }
  if ( !v4 )
  {
    result = (unsigned int)(v2 - 32);
    if ( (unsigned int)(v2 - 97) > 0x19 )
      return (unsigned int)v2;
    return result;
  }
  if ( (unsigned int)v2 < 0x100 )
  {
    if ( !a2 )
    {
      if ( (unsigned int)sub_140014930((unsigned int)v2) )
        goto LABEL_17;
      return (unsigned int)v2;
    }
    v7 = BYTE1(v2);
    if ( (*(_BYTE *)(*(_QWORD *)(a2 + 8) + 2 * v2) & 2) == 0 )
      return (unsigned int)v2;
LABEL_13:
    v8 = *(unsigned __int16 *)(*(_QWORD *)(a2 + 8) + 2i64 * v7) >> 15;
    v9 = (int)v2 >> 8;
    goto LABEL_14;
  }
  v7 = BYTE1(v2);
  if ( a2 )
    goto LABEL_13;
LABEL_17:
  v9 = (int)v2 >> 8;
  v8 = _pctype_func()[BYTE1(v2)] & 0x8000;
LABEL_14:
  if ( v8 )
  {
    String = v9;
    v13 = v2;
    v14 = 0;
  }
  else
  {
    String = v2;
    v13 = 0;
  }
  v10 = sub_1400099DC(v4, 0x200u, &String, &DestStr, 3, CodePage, 1);
  if ( !v10 )
    return (unsigned int)v2;
  v11 = v10 == 1;
  result = (unsigned __int8)DestStr;
  if ( !v11 )
    return HIBYTE(DestStr) | ((unsigned __int8)DestStr << 8);
  return result;
}


// --- Function: DeleteCriticalSection ---
// attributes: thunk
void __stdcall DeleteCriticalSection(LPCRITICAL_SECTION lpCriticalSection)
{
  __imp_DeleteCriticalSection(lpCriticalSection);
}


// --- Function: sub_14000980C ---
BOOL __fastcall sub_14000980C(struct _RTL_CRITICAL_SECTION *a1)
{
  return InitializeCriticalSectionEx(a1, 0xFA0u, 0);
}


// --- Function: EnterCriticalSection ---
// attributes: thunk
void __stdcall EnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection)
{
  __imp_EnterCriticalSection(lpCriticalSection);
}


// --- Function: LeaveCriticalSection ---
// attributes: thunk
void __stdcall LeaveCriticalSection(LPCRITICAL_SECTION lpCriticalSection)
{
  __imp_LeaveCriticalSection(lpCriticalSection);
}


// --- Function: sub_1400099DC ---
__int64 __fastcall sub_1400099DC(
        LPCWSTR lpLocaleName,
        DWORD dwMapFlags,
        char *String,
        int a4,
        LPWSTR lpDestStr,
        int cchDest,
        UINT CodePage,
        int a8)
{
  int v8; // edi
  int v12; // eax
  bool v13; // cc
  int v14; // eax
  int v15; // er14
  unsigned __int64 v16; // rcx
  __int64 v17; // rax
  void *v18; // rsp
  WCHAR *v19; // rbx
  WCHAR *v20; // rax
  int v22; // eax
  unsigned int v23; // esi
  unsigned __int64 v24; // rcx
  unsigned __int64 v25; // rdx
  __int64 v26; // rax
  void *v27; // rsp
  WCHAR *v28; // rdi
  WCHAR *v29; // rax
  WCHAR *v30; // rcx
  bool v31; // zf
  _BYTE v32[32]; // [rsp+0h] [rbp-50h] BYREF
  LPWSTR lpWideCharStr; // [rsp+20h] [rbp-30h]
  int cchWideChar; // [rsp+28h] [rbp-28h]
  LPNLSVERSIONINFO lpVersionInformation; // [rsp+30h] [rbp-20h]
  LPVOID lpReserved; // [rsp+38h] [rbp-18h]
  _DWORD v37[8]; // [rsp+50h] [rbp+0h] BYREF

  v8 = a4;
  if ( a4 > 0 )
  {
    v12 = _strncnt(String, a4);
    v13 = v12 < v8;
    v8 = v12 + 1;
    if ( !v13 )
      v8 = v12;
  }
  v14 = MultiByteToWideChar(CodePage, a8 != 0 ? 9 : 1, String, v8, 0i64, 0);
  v15 = v14;
  if ( !v14 )
    return 0i64;
  v16 = (2i64 * v14 + 16) & -(__int64)(2i64 * v14 < (unsigned __int64)(2i64 * v14 + 16));
  if ( !v16 )
    return 0i64;
  if ( v16 > 0x400 )
  {
    v20 = (WCHAR *)j__malloc_base(v16);
    v19 = v20;
    if ( !v20 )
      goto LABEL_14;
    *(_DWORD *)v20 = 56797;
  }
  else
  {
    v17 = v16 + 15;
    if ( v16 + 15 <= v16 )
      v17 = 0xFFFFFFFFFFFFFF0i64;
    v18 = alloca(v17 & 0xFFFFFFFFFFFFFFF0ui64);
    v19 = (WCHAR *)v37;
    if ( v32 == (_BYTE *)-80i64 )
      return 0i64;
    v37[0] = 52428;
  }
  v19 += 8;
LABEL_14:
  if ( !v19 )
    return 0i64;
  if ( !MultiByteToWideChar(CodePage, 1u, String, v8, v19, v15)
    || (v22 = LCMapStringEx(lpLocaleName, dwMapFlags, v19, v15, 0i64, 0, 0i64, 0i64, 0i64), (v23 = v22) == 0) )
  {
    if ( *((_DWORD *)v19 - 4) == 56797 )
      sub_140012D00(v19 - 8);
    return 0i64;
  }
  if ( (dwMapFlags & 0x400) != 0 )
  {
    if ( cchDest && v22 <= cchDest )
      LCMapStringEx(lpLocaleName, dwMapFlags, v19, v15, lpDestStr, cchDest, 0i64, 0i64, 0i64);
    goto LABEL_43;
  }
  v24 = 2i64 * v22 + 16;
  v25 = v24 & -(__int64)(2i64 * v22 < v24);
  if ( v25 )
  {
    if ( v25 > 0x400 )
    {
      v29 = (WCHAR *)j__malloc_base(v24 & -(__int64)(2i64 * v22 < v24));
      v28 = v29;
      if ( !v29 )
        goto LABEL_33;
      *(_DWORD *)v29 = 56797;
    }
    else
    {
      v26 = v25 + 15;
      if ( v25 + 15 <= v25 )
        v26 = 0xFFFFFFFFFFFFFF0i64;
      v27 = alloca(v26 & 0xFFFFFFFFFFFFFFF0ui64);
      v28 = (WCHAR *)v37;
      if ( v32 == (_BYTE *)-80i64 )
        goto LABEL_43;
      v37[0] = 52428;
    }
    v28 += 8;
LABEL_33:
    if ( v28 )
    {
      if ( !LCMapStringEx(lpLocaleName, dwMapFlags, v19, v15, v28, v23, 0i64, 0i64, 0i64) )
      {
        if ( *((_DWORD *)v28 - 4) == 56797 )
          sub_140012D00(v28 - 8);
        v30 = v19 - 8;
        v31 = *((_DWORD *)v19 - 4) == 56797;
        goto LABEL_44;
      }
      lpReserved = 0i64;
      lpVersionInformation = 0i64;
      if ( cchDest )
      {
        cchWideChar = cchDest;
        lpWideCharStr = lpDestStr;
      }
      else
      {
        cchWideChar = 0;
        lpWideCharStr = 0i64;
      }
      v23 = WideCharToMultiByte(
              CodePage,
              0,
              v28,
              v23,
              (LPSTR)lpWideCharStr,
              cchWideChar,
              (LPCCH)lpVersionInformation,
              (LPBOOL)lpReserved);
      if ( *((_DWORD *)v28 - 4) == 56797 )
        sub_140012D00(v28 - 8);
    }
  }
LABEL_43:
  v30 = v19 - 8;
  v31 = *((_DWORD *)v19 - 4) == 56797;
LABEL_44:
  if ( v31 )
    sub_140012D00(v30);
  return v23;
}


// --- Function: sub_140009D00 ---
__int64 __fastcall sub_140009D00(__int64 a1)
{
  __int64 v1; // rcx
  __int64 result; // rax

  if ( a1 == _security_cookie )
  {
    v1 = __ROL8__(a1, 16);
    if ( !(_WORD)v1 )
      return result;
    a1 = __ROR8__(v1, 16);
  }
  return sub_14000A73C(a1);
}


// --- Function: sub_140009D20 ---
// attributes: thunk
__int64 __fastcall sub_140009D20(LPVOID lpMem)
{
  return sub_14000A9A8(lpMem);
}


// --- Function: sub_140009DD0 ---
__int64 __fastcall sub_140009DD0(__int64 a1, __int64 a2, __int64 a3, __int64 (__fastcall *a4)(__int64))
{
  __int64 i; // rbx
  __int64 result; // rax

  for ( i = 0i64; i != a3; ++i )
  {
    a1 -= a2;
    result = a4(a1);
  }
  return result;
}


// --- Function: sub_140009E68 ---
char __fastcall sub_140009E68(int a1)
{
  if ( !a1 )
    byte_140040CD0 = 1;
  sub_14000A470();
  if ( !_vcrt_initialize() )
    return 0;
  if ( !(unsigned __int8)sub_140017070() )
  {
    _vcrt_uninitialize(0);
    return 0;
  }
  return 1;
}


// --- Function: sub_14000A06C ---
_QWORD *__fastcall sub_14000A06C(_QWORD *a1, char a2)
{
  *a1 = &type_info::`vftable';
  if ( (a2 & 1) != 0 )
    sub_140009D20(a1);
  return a1;
}


// --- Function: sub_14000A32C ---
__int64 __fastcall sub_14000A32C(unsigned __int64 a1, __int64 a2, __int64 a3)
{
  unsigned __int64 v3; // r9
  unsigned __int64 v4; // r10
  __int64 v5; // rcx
  __int64 v6; // rax

  v3 = a1;
  v4 = a1;
  if ( (*(_BYTE *)a3 & 4) != 0 )
    v4 = -*(_DWORD *)(a3 + 8) & (a1 + *(int *)(a3 + 4));
  v5 = *(unsigned int *)(*(_QWORD *)(a2 + 16) + 8i64);
  v6 = *(_QWORD *)(a2 + 8);
  if ( (*(_BYTE *)(v5 + v6 + 3) & 0xF) != 0 )
    v3 += *(_BYTE *)(v5 + v6 + 3) & 0xF0;
  return sub_140009D00(*(_QWORD *)((int)(*(_DWORD *)a3 & 0xFFFFFFF8) + v4) ^ v3);
}


// --- Function: sub_14000A38C ---
__int64 __fastcall sub_14000A38C(__int64 a1, unsigned __int64 a2, __int64 a3, __int64 a4)
{
  __int64 v4; // rbx
  __int64 result; // rax

  v4 = *(_QWORD *)(a4 + 56);
  sub_14000A32C(a2, a4, v4 + 4);
  result = 1i64;
  if ( ((((*(_DWORD *)(a1 + 4) & 0x66) != 0) + 1) & *(_DWORD *)(v4 + 4)) != 0 )
    return sub_14000B9B8(a1);
  return result;
}


// --- Function: __alloca_probe ---
unsigned __int64 __fastcall _alloca_probe()
{
  unsigned __int64 result; // rax
  char *v1; // r10
  char *StackLimit; // r11
  char v3; // [rsp+18h] [rbp+8h] BYREF

  v1 = &v3 - result;
  if ( (unsigned __int64)&v3 < result )
    v1 = 0i64;
  StackLimit = (char *)NtCurrentTeb()->NtTib.StackLimit;
  if ( v1 < StackLimit )
  {
    LOWORD(v1) = (unsigned __int16)v1 & 0xF000;
    do
    {
      StackLimit -= 4096;
      *StackLimit = 0;
    }
    while ( v1 != StackLimit );
  }
  return result;
}


// --- Function: sub_14000A470 ---
__int64 sub_14000A470()
{
  int v5; // ebp
  bool v7; // zf
  int v12; // edi
  int v13; // eax
  unsigned __int64 v14; // rax
  __int64 v15; // rcx
  int v16; // er8
  int v17; // er9
  int v18; // esi
  int v19; // er10
  unsigned int v20; // er11
  unsigned __int64 v36; // rax
  int v37; // eax
  unsigned __int64 v38; // rax
  __int64 v39; // rcx
  int v41; // [rsp+20h] [rbp+8h]

  _RAX = 0i64;
  __asm { cpuid }
  v5 = _RAX;
  _RAX = 1i64;
  v7 = ((unsigned int)_RBX ^ 0x756E6547 | (unsigned int)_RCX ^ 0x6C65746E | (unsigned int)_RDX ^ 0x49656E69) == 0;
  __asm { cpuid }
  v12 = _RCX;
  if ( v7
    && ((v13 = _RAX & 0xFFF3FF0, qword_14003F0A0 = 0x8000i64, qword_14003F0A8 = -1i64, v13 == 67264)
     || v13 == 132704
     || v13 == 132720
     || (v14 = (unsigned int)(v13 - 198224), (unsigned int)v14 <= 0x20) && (v15 = 0x100010001i64, _bittest64(&v15, v14))) )
  {
    v16 = dword_140040D0C | 1;
    dword_140040D0C |= 1u;
  }
  else
  {
    v16 = dword_140040D0C;
  }
  v17 = 0;
  v18 = 0;
  v19 = 0;
  v20 = 0;
  if ( v5 >= 7 )
  {
    _RAX = 7i64;
    __asm { cpuid }
    v18 = _RDX;
    v17 = _RBX;
    if ( (_RBX & 0x200) != 0 )
      dword_140040D0C = v16 | 2;
    if ( (int)_RAX >= 1 )
    {
      _RAX = 7i64;
      __asm { cpuid }
      v19 = _RDX;
    }
    _RAX = 36i64;
    if ( v5 >= 36 )
    {
      __asm { cpuid }
      v20 = _RBX;
    }
  }
  v36 = qword_14003F090 & 0xFFFFFFFFFFFFFFFEui64;
  dword_14003F098 = 1;
  dword_14003F09C = 2;
  qword_14003F090 &= ~1ui64;
  if ( (v12 & 0x100000) != 0 )
  {
    v36 &= ~0x10ui64;
    dword_14003F098 = 2;
    qword_14003F090 = v36;
    dword_14003F09C = 6;
  }
  if ( (v12 & 0x8000000) != 0 )
  {
    __asm { xgetbv }
    v41 = v36;
    if ( (v12 & 0x10000000) == 0 || (v36 & 6) != 6 )
    {
LABEL_32:
      if ( (v19 & 0x200000) != 0 && (*(_QWORD *)&v41 & 0x80000i64) != 0 )
        qword_14003F090 &= ~0x80ui64;
      return 0i64;
    }
    v37 = dword_14003F09C | 8;
    dword_14003F098 = 3;
    dword_14003F09C |= 8u;
    if ( (v17 & 0x20) != 0 )
    {
      dword_14003F098 = 5;
      dword_14003F09C = v37 | 0x20;
      v38 = qword_14003F090 & 0xFFFFFFFFFFFFFFFDui64;
      qword_14003F090 &= ~2ui64;
      if ( (v17 & 0xD0030000) != -805109760 )
      {
LABEL_26:
        if ( (v18 & 0x800000) != 0 )
          qword_14003F090 = v38 & 0xFFFFFFFFFEFFFFFFui64;
        if ( (v19 & 0x80000) != 0 && (v41 & 0xE0) == 0xE0 )
        {
          dword_140040D08 = v20 & 0x400FF;
          v39 = qword_14003F090 & ~(HIWORD(v20) & 6 | 0x1000029i64);
          qword_14003F090 = v39;
          if ( (unsigned __int8)v20 > 1u )
            qword_14003F090 = v39 & 0xFFFFFFFFFFFFFFBFui64;
        }
        goto LABEL_32;
      }
      if ( (v41 & 0xE0) == 0xE0 )
      {
        dword_14003F09C |= 0x40u;
        v38 = qword_14003F090 & 0xFFFFFFFFFFFFFFDBui64;
        dword_14003F098 = 6;
        qword_14003F090 &= 0xFFFFFFFFFFFFFFDBui64;
        goto LABEL_26;
      }
    }
    v38 = qword_14003F090;
    goto LABEL_26;
  }
  return 0i64;
}


// --- Function: sub_14000A73C ---
__int64 __fastcall sub_14000A73C(DWORD64 a1)
{
  DWORD64 retaddr; // [rsp+38h] [rbp+0h]
  DWORD64 v3; // [rsp+40h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(2u);
  capture_previous_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140040D20 = retaddr;
  ContextRecord.Rcx = v3;
  dword_140040D10 = -1073740791;
  dword_140040D14 = 1;
  dword_140040D28 = 1;
  unk_140040D30 = 2i64;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_14000A810 ---
__int64 sub_14000A810()
{
  return sub_14000A824(8i64);
}


// --- Function: sub_14000A824 ---
__int64 __fastcall sub_14000A824(unsigned int a1)
{
  DWORD64 retaddr; // [rsp+28h] [rbp+0h]
  unsigned int v3; // [rsp+30h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(v3);
  capture_current_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140040D20 = retaddr;
  dword_140040D10 = -1073740791;
  dword_140040D14 = 1;
  dword_140040D28 = 1;
  unk_140040D30 = v3;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_14000A9A8 ---
// attributes: thunk
__int64 __fastcall sub_14000A9A8(LPVOID lpMem)
{
  return sub_140012D00(lpMem);
}


// --- Function: sub_14000A9BC ---
void sub_14000A9BC()
{
  dword_140041280 = 0;
}


// --- Function: sub_14000A9C8 ---
void __fastcall sub_14000A9C8(unsigned int a1)
{
  DWORD64 Rip; // rbx
  struct _IMAGE_RUNTIME_FUNCTION_ENTRY *v3; // rax
  BOOL v4; // ebx
  struct _EXCEPTION_POINTERS ExceptionInfo; // [rsp+40h] [rbp-C0h] BYREF
  int v6[4]; // [rsp+50h] [rbp-B0h] BYREF
  DWORD64 v7; // [rsp+60h] [rbp-A0h]
  struct _CONTEXT ContextRecord; // [rsp+F0h] [rbp-10h] BYREF
  DWORD64 retaddr; // [rsp+5C8h] [rbp+4C8h]
  __int64 v10; // [rsp+5D0h] [rbp+4D0h] BYREF
  unsigned __int64 ImageBase; // [rsp+5D8h] [rbp+4D8h] BYREF
  unsigned __int64 EstablisherFrame; // [rsp+5E0h] [rbp+4E0h] BYREF
  PVOID HandlerData; // [rsp+5E8h] [rbp+4E8h] BYREF

  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(a1);
  sub_14000A9BC();
  sub_140029E10(&ContextRecord, 0i64, 1232i64);
  RtlCaptureContext(&ContextRecord);
  Rip = ContextRecord.Rip;
  v3 = RtlLookupFunctionEntry(ContextRecord.Rip, &ImageBase, 0i64);
  if ( v3 )
    RtlVirtualUnwind(0, ImageBase, Rip, v3, &ContextRecord, &HandlerData, &EstablisherFrame, 0i64);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v10;
  sub_140029E10(v6, 0i64, 152i64);
  v7 = retaddr;
  v6[0] = 1073741845;
  v6[1] = 1;
  v4 = IsDebuggerPresent();
  ExceptionInfo.ExceptionRecord = (PEXCEPTION_RECORD)v6;
  ExceptionInfo.ContextRecord = &ContextRecord;
  SetUnhandledExceptionFilter(0i64);
  if ( !UnhandledExceptionFilter(&ExceptionInfo) && !v4 )
    sub_14000A9BC();
}


// --- Function: sub_14000AB14 ---
// attributes: thunk
__int64 sub_14000AB14()
{
  return sub_140008E14();
}


// --- Function: sub_14000AB1C ---
bool sub_14000AB1C()
{
  HMODULE ModuleHandleW; // rax
  __int64 v1; // rcx
  bool result; // al

  ModuleHandleW = GetModuleHandleW(0i64);
  result = ModuleHandleW
        && *(_WORD *)ModuleHandleW == 23117
        && (v1 = *((int *)ModuleHandleW + 15), *(_DWORD *)((char *)ModuleHandleW + v1) == 17744)
        && *(_WORD *)((char *)ModuleHandleW + v1 + 24) == 523
        && *(_DWORD *)((char *)ModuleHandleW + v1 + 132) > 0xEu
        && *(_DWORD *)((char *)ModuleHandleW + v1 + 248) != 0;
  return result;
}


// --- Function: sub_14000AB70 ---
LPTOP_LEVEL_EXCEPTION_FILTER sub_14000AB70()
{
  return SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)sub_14000AB80);
}


// --- Function: sub_14000AB80 ---
__int64 __fastcall sub_14000AB80(_QWORD *a1)
{
  _DWORD *v1; // rbx
  int v3; // edx
  __int64 v5; // rbx

  v1 = (_DWORD *)*a1;
  if ( *(_DWORD *)*a1 == -529697949 && v1[6] == 4 )
  {
    v3 = v1[8];
    if ( v3 == 429065504 || (unsigned int)(v3 - 429065505) <= 1 || v3 == 26820608 )
    {
      *(_QWORD *)_current_exception() = v1;
      v5 = a1[1];
      *(_QWORD *)_current_exception_context() = v5;
      sub_140015F6C();
    }
  }
  return 0i64;
}


// --- Function: sub_14000ABE4 ---
__int64 sub_14000ABE4()
{
  uintptr_t v0; // rax
  __int64 result; // rax
  unsigned __int64 v2; // [rsp+20h] [rbp-10h] BYREF
  struct _FILETIME SystemTimeAsFileTime; // [rsp+40h] [rbp+10h] BYREF
  LARGE_INTEGER PerformanceCount; // [rsp+48h] [rbp+18h] BYREF

  v0 = _security_cookie;
  if ( _security_cookie == 0x2B992DDFA232i64 )
  {
    SystemTimeAsFileTime = 0i64;
    GetSystemTimeAsFileTime(&SystemTimeAsFileTime);
    v2 = (unsigned __int64)SystemTimeAsFileTime;
    v2 ^= GetCurrentThreadId();
    v2 ^= GetCurrentProcessId();
    QueryPerformanceCounter(&PerformanceCount);
    v0 = ((unsigned __int64)&v2 ^ v2 ^ PerformanceCount.QuadPart ^ ((unsigned __int64)PerformanceCount.LowPart << 32)) & 0xFFFFFFFFFFFFi64;
    if ( v0 == 0x2B992DDFA232i64 )
      v0 = 0x2B992DDFA233i64;
    _security_cookie = v0;
  }
  result = ~v0;
  qword_14003F080 = result;
  return result;
}


// --- Function: sub_14000AC9C ---
void sub_14000AC9C()
{
  InitializeSListHead(&stru_140041290);
}


// --- Function: sub_14000ACAC ---
void *sub_14000ACAC()
{
  return &unk_1400412A0;
}


// --- Function: sub_14000ACDC ---
void *sub_14000ACDC()
{
  return &unk_140041E90;
}


// --- Function: sub_14000ACE4 ---
void *sub_14000ACE4()
{
  return &unk_140041E88;
}


// --- Function: sub_14000ACEC ---
void sub_14000ACEC()
{
  void (**i)(void); // rbx

  for ( i = qword_14003AFA0; i < qword_14003AFA0; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_14000AD28 ---
void __fastcall sub_14000AD28()
{
  void (**i)(void); // rbx

  for ( i = &qword_14003AFB0; i < &qword_14003AFB0; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_14000AD70 ---
__int64 __fastcall sub_14000AD70(unsigned int *a1, __int64 a2, __int64 a3)
{
  __int64 v4; // rax
  _QWORD v6[3]; // [rsp+50h] [rbp-18h] BYREF

  v6[0] = a1;
  v6[1] = a3;
  v4 = sub_14000C014();
  (*(void (__fastcall **)(_QWORD, _QWORD *))(v4 + 16))(*a1, v6);
  return 0i64;
}


// --- Function: sub_14000ADC4 ---
__int64 __fastcall sub_14000ADC4(unsigned int *a1, __int64 a2, __int64 a3)
{
  __int64 v4; // rax
  _QWORD v6[3]; // [rsp+50h] [rbp-18h] BYREF

  v6[0] = a1;
  v6[1] = a3;
  v4 = sub_14000C014();
  (*(void (__fastcall **)(_QWORD, _QWORD *))(v4 + 16))(*a1, v6);
  return 0i64;
}


// --- Function: sub_14000AE18 ---
__int64 __fastcall sub_14000AE18(__int64 a1, int a2)
{
  int v2; // edi
  __int64 result; // rax

  v2 = *(_DWORD *)(a1 + 12);
  if ( !v2 )
    return 0i64;
  while ( 1 )
  {
    result = *(_QWORD *)(sub_14000C014() + 96) + 20i64 * (unsigned int)--v2 + *(int *)(a1 + 16);
    if ( a2 > *(_DWORD *)(result + 4) && a2 <= *(_DWORD *)(result + 8) )
      break;
    if ( !v2 )
      return 0i64;
  }
  return result;
}


// --- Function: sub_14000AE7C ---
__int64 __fastcall sub_14000AE7C(_BYTE *a1, __int64 a2, __int64 a3, int a4, char a5)
{
  char v5; // bl
  int *v6; // r10
  __int64 v11; // rcx
  int v12; // eax
  int v13; // eax
  int v14; // edx
  _BYTE *v15; // r8
  _BYTE *v16; // r9
  __int64 v17; // rcx
  int *v18; // r9
  unsigned int v19; // er10
  int v20; // eax
  int v21; // ecx
  __int64 v22; // rcx

  v5 = *a1;
  v6 = (int *)(a1 + 1);
  *(_BYTE *)a2 = *a1;
  if ( (v5 & 4) != 0 )
  {
    v11 = *(_BYTE *)v6 & 0xF;
    v6 = (int *)((char *)v6 - byte_14002FCD0[v11]);
    *(_DWORD *)(a2 + 4) = (unsigned int)*(v6 - 1) >> byte_14002FCD0[v11 + 16];
  }
  if ( (v5 & 8) != 0 )
  {
    v12 = *v6++;
    *(_DWORD *)(a2 + 8) = v12;
  }
  if ( (v5 & 0x10) != 0 )
  {
    v13 = *v6++;
    *(_DWORD *)(a2 + 12) = v13;
  }
  v14 = 0;
  v15 = v6 + 1;
  if ( a5 || (v5 & 2) == 0 )
  {
    *(_DWORD *)(a2 + 16) = *v6;
  }
  else
  {
    *(_DWORD *)(a2 + 16) = 0;
    if ( !*v6 )
      __fastfail(7u);
    v16 = (_BYTE *)(*v6 + a3);
    v17 = *v16 & 0xF;
    v18 = (int *)&v16[-byte_14002FCD0[v17]];
    v19 = (unsigned int)*(v18 - 1) >> byte_14002FCD0[v17 + 16];
    if ( v19 )
    {
      while ( 1 )
      {
        v20 = *v18;
        v21 = v18[1];
        v18 += 2;
        if ( v20 == a4 )
          break;
        if ( ++v14 >= v19 )
          goto LABEL_17;
      }
      *(_DWORD *)(a2 + 16) = v21;
    }
  }
LABEL_17:
  if ( (v5 & 1) != 0 )
  {
    v22 = *v15 & 0xF;
    v15 -= byte_14002FCD0[v22];
    *(_DWORD *)(a2 + 20) = *((_DWORD *)v15 - 1) >> byte_14002FCD0[v22 + 16];
  }
  return v15 - a1;
}


// --- Function: sub_14000B074 ---
_QWORD *__fastcall sub_14000B074(_QWORD *a1, ULONG64 *a2, __int64 a3, _QWORD *a4)
{
  int v4; // ebp
  int v9; // er14
  ULONG64 v10; // rdi
  __int64 v11; // rbx
  PRUNTIME_FUNCTION v12; // rax
  __int64 v13; // rcx
  unsigned __int64 v14; // r8
  unsigned int v15; // er9
  _DWORD *v16; // rdx
  unsigned __int64 ImageBase; // [rsp+50h] [rbp+8h] BYREF

  v4 = *(_DWORD *)(a3 + 12);
  v9 = sub_14000C258(a3);
  *a4 = *a1;
  while ( v4 )
  {
    v10 = a2[1];
    v11 = *(int *)(a3 + 16) + 20i64 * (unsigned int)--v4;
    if ( v9 > *(_DWORD *)(v11 + v10 + 4) && v9 <= *(_DWORD *)(v11 + v10 + 8) )
    {
      v12 = RtlLookupFunctionEntry(*a2, &ImageBase, 0i64);
      v13 = 0i64;
      v14 = ImageBase + *(int *)(v11 + v10 + 16);
      v15 = *(_DWORD *)(v11 + v10 + 12);
      if ( v15 )
      {
        v16 = (_DWORD *)(v14 + 12);
        while ( *v16 != (unsigned __int64)v12->BeginAddress )
        {
          v13 = (unsigned int)(v13 + 1);
          v16 += 5;
          if ( (unsigned int)v13 >= v15 )
            goto LABEL_8;
        }
LABEL_11:
        *a4 = *(_QWORD *)(*(int *)(v14 + 20 * v13 + 16) + *a1);
        return a4;
      }
LABEL_8:
      if ( (unsigned int)v13 < v15 )
        goto LABEL_11;
    }
  }
  return a4;
}


// --- Function: sub_14000B180 ---
_OWORD *__fastcall sub_14000B180(_OWORD *a1, __int64 a2, int a3, __int64 a4, __int64 a5)
{
  unsigned int v9; // ebp
  int v10; // eax
  int v11; // er10
  int v12; // er9
  __int64 v13; // rdi
  __int64 v14; // r11
  int v15; // er8
  int v16; // er13
  unsigned int v17; // edx
  int v18; // ebx
  __int64 v19; // rax
  __int64 v20; // r9
  unsigned int v21; // edx
  _DWORD *v22; // rcx
  int v23; // eax
  _OWORD *result; // rax
  __int128 v25; // [rsp+20h] [rbp-48h]
  __int128 v26; // [rsp+30h] [rbp-38h]

  v9 = *(_DWORD *)(a5 + 12);
  v10 = sub_14000C258(a5);
  v11 = 0;
  v12 = v10;
  if ( !v9 )
    abort();
  v13 = *(_QWORD *)(a4 + 8);
  v14 = *(int *)(a5 + 16);
  v15 = -1;
  v16 = -1;
  v17 = v9;
  while ( 1 )
  {
    v18 = v17--;
    v19 = v13 + 20i64 * v17;
    if ( v12 > *(_DWORD *)(v19 + v14 + 4) && v12 <= *(_DWORD *)(v19 + v14 + 8) )
      break;
    if ( !v17 )
    {
      v20 = 0i64;
      goto LABEL_7;
    }
  }
  v20 = v14 + v13 + 20i64 * (unsigned int)(v18 - 1);
LABEL_7:
  v21 = 0;
  v22 = (_DWORD *)(v13 + v14);
  do
  {
    if ( (!v20 || *v22 > *(_DWORD *)(v20 + 4) && v22[1] <= *(_DWORD *)(v20 + 8)) && a3 >= *v22 && a3 <= v22[1] )
    {
      v16 = v21;
      if ( v15 == -1 )
        v15 = v21;
    }
    ++v21;
    v22 += 5;
  }
  while ( v21 < v9 );
  v23 = 0;
  *(_QWORD *)&v25 = a2;
  *(_QWORD *)&v26 = a2;
  if ( v15 != -1 )
    v23 = v15;
  DWORD2(v25) = v23;
  if ( v15 != -1 )
    v11 = v16 + 1;
  result = a1;
  DWORD2(v26) = v11;
  *a1 = v25;
  a1[1] = v26;
  return result;
}


// --- Function: sub_14000B2B8 ---
__int128 *__fastcall sub_14000B2B8(__int128 *a1, int *a2, int a3)
{
  __int128 v5; // xmm6
  int v7; // esi
  int v8; // er15
  int v9; // er10
  _BYTE *v10; // r11
  __int64 v11; // rax
  __int64 v12; // rcx
  __int64 v13; // r9
  unsigned int v14; // eax
  __int64 v15; // rcx
  __int64 v16; // r8
  _BYTE *v17; // rdx
  int v18; // eax
  __int64 v19; // rcx
  _DWORD *v20; // r11
  int v21; // eax
  int v22; // eax
  __int128 *result; // rax
  __int128 v24; // [rsp+20h] [rbp-58h]
  __int128 v25; // [rsp+30h] [rbp-48h]
  __int128 v26; // [rsp+40h] [rbp-38h] BYREF

  *(_QWORD *)&v24 = a2;
  *(_QWORD *)&v25 = a2;
  DWORD2(v24) = 0;
  v5 = v24;
  v26 = v24;
  v7 = 0;
  sub_14000B65C(a2, &v26);
  v8 = *a2;
  v9 = 0;
  if ( *a2 )
  {
    v10 = (_BYTE *)*((_QWORD *)a2 + 1);
    do
    {
      v11 = *((_QWORD *)a2 + 3);
      if ( a3 >= (int)v11 && a3 <= SHIDWORD(v11) )
      {
        v7 = v9;
        DWORD2(v24) = 0;
        v5 = v24;
      }
      v12 = *v10 & 0xF;
      ++v9;
      v13 = byte_14002FCD0[v12];
      LOBYTE(v12) = byte_14002FCD0[v12 + 16];
      v14 = *(_DWORD *)&v10[-v13 - 4];
      *((_QWORD *)a2 + 1) = &v10[-v13];
      a2[6] = v14 >> v12;
      v15 = v10[-v13] & 0xF;
      v16 = byte_14002FCD0[v15];
      v17 = &v10[-v16 - v13];
      v18 = *((_DWORD *)v17 - 1) >> byte_14002FCD0[v15 + 16];
      *((_QWORD *)a2 + 1) = v17;
      a2[7] = v18;
      v19 = *v17 & 0xF;
      v20 = &v10[-byte_14002FCD0[v19] - v16 - v13];
      v21 = *(v20 - 1) >> byte_14002FCD0[v19 + 16];
      *((_QWORD *)a2 + 1) = v20;
      a2[8] = v21;
      v22 = *v20;
      v10 = v20 + 1;
      *((_QWORD *)a2 + 1) = v10;
      a2[9] = v22;
    }
    while ( v9 != v8 );
  }
  v26 = v5;
  DWORD2(v25) = v7 + 1;
  sub_14000B65C(a2, &v26);
  result = a1;
  *a1 = v5;
  a1[1] = v25;
  return result;
}


// --- Function: sub_14000B65C ---
__int64 __fastcall sub_14000B65C(__int64 a1, __int64 a2)
{
  _BYTE *v2; // r8
  __int64 v4; // rcx
  _BYTE *v5; // r8
  __int64 v6; // rcx
  __int64 v7; // rax
  _BYTE *v8; // r8
  __int64 v9; // rcx
  __int64 v10; // rax
  unsigned int *v11; // r8
  _BYTE *v12; // r10
  bool v13; // zf
  __int64 result; // rax
  __int64 v15; // rbx
  __int64 v16; // rcx
  __int64 v17; // r9
  unsigned int v18; // eax
  __int64 v19; // rcx
  __int64 v20; // r8
  _BYTE *v21; // rdx
  unsigned int v22; // eax
  __int64 v23; // rcx
  __int64 v24; // rax
  _DWORD *v25; // r10
  __int64 v26; // rcx
  __int64 v27; // r9
  __int64 v28; // rcx
  __int64 v29; // r8
  _BYTE *v30; // rdx
  __int64 v31; // rcx
  unsigned int *v32; // r10

  v2 = *(_BYTE **)(a1 + 16);
  *(_QWORD *)(a1 + 8) = v2;
  v4 = *v2 & 0xF;
  v5 = &v2[-byte_14002FCD0[v4]];
  *(_DWORD *)(a1 + 24) = *((_DWORD *)v5 - 1) >> byte_14002FCD0[v4 + 16];
  *(_QWORD *)(a1 + 8) = v5;
  v6 = *v5 & 0xF;
  v7 = byte_14002FCD0[v6];
  LOBYTE(v6) = byte_14002FCD0[v6 + 16];
  v8 = &v5[-v7];
  LODWORD(v7) = *((_DWORD *)v8 - 1);
  *(_QWORD *)(a1 + 8) = v8;
  *(_DWORD *)(a1 + 28) = (unsigned int)v7 >> v6;
  v9 = *v8 & 0xF;
  v10 = byte_14002FCD0[v9];
  LOBYTE(v9) = byte_14002FCD0[v9 + 16];
  v11 = (unsigned int *)&v8[-v10];
  LODWORD(v10) = *(v11 - 1);
  v12 = v11 + 1;
  *(_QWORD *)(a1 + 8) = v11;
  v13 = *(_DWORD *)(a2 + 8) == 0;
  *(_DWORD *)(a1 + 32) = (unsigned int)v10 >> v9;
  result = *v11;
  *(_QWORD *)(a1 + 8) = v11 + 1;
  *(_DWORD *)(a1 + 36) = result;
  if ( !v13 )
  {
    v15 = *(unsigned int *)(a2 + 8);
    do
    {
      v16 = *v12 & 0xF;
      v17 = byte_14002FCD0[v16];
      LOBYTE(v16) = byte_14002FCD0[v16 + 16];
      v18 = *(_DWORD *)&v12[-v17 - 4];
      *(_QWORD *)(a1 + 8) = &v12[-v17];
      *(_DWORD *)(a1 + 24) = v18 >> v16;
      v19 = v12[-v17] & 0xF;
      v20 = byte_14002FCD0[v19];
      LOBYTE(v19) = byte_14002FCD0[v19 + 16];
      v21 = &v12[-v20 - v17];
      v22 = *((_DWORD *)v21 - 1);
      *(_QWORD *)(a1 + 8) = v21;
      *(_DWORD *)(a1 + 28) = v22 >> v19;
      v23 = *v21 & 0xF;
      v24 = byte_14002FCD0[v23];
      LOBYTE(v23) = byte_14002FCD0[v23 + 16];
      v25 = &v12[-v24 - v20 - v17];
      LODWORD(v24) = *(v25 - 1);
      *(_QWORD *)(a1 + 8) = v25;
      *(_DWORD *)(a1 + 32) = (unsigned int)v24 >> v23;
      LODWORD(v24) = *v25++;
      *(_QWORD *)(a1 + 8) = v25;
      *(_DWORD *)(a1 + 36) = v24;
      v26 = *(_BYTE *)v25 & 0xF;
      v27 = byte_14002FCD0[v26];
      LOBYTE(v26) = byte_14002FCD0[v26 + 16];
      LODWORD(v24) = *(_DWORD *)((char *)v25 - v27 - 4);
      *(_QWORD *)(a1 + 8) = (char *)v25 - v27;
      *(_DWORD *)(a1 + 24) = (unsigned int)v24 >> v26;
      v28 = *((_BYTE *)v25 - v27) & 0xF;
      v29 = byte_14002FCD0[v28];
      v30 = (char *)v25 - v29 - v27;
      LODWORD(v24) = *((_DWORD *)v30 - 1) >> byte_14002FCD0[v28 + 16];
      *(_QWORD *)(a1 + 8) = v30;
      *(_DWORD *)(a1 + 28) = v24;
      v31 = *v30 & 0xF;
      v32 = (_DWORD *)((char *)v25 + -v29 - byte_14002FCD0[v31] - v27);
      LODWORD(v24) = *(v32 - 1) >> byte_14002FCD0[v31 + 16];
      *(_QWORD *)(a1 + 8) = v32;
      *(_DWORD *)(a1 + 32) = v24;
      result = *v32;
      v12 = v32 + 1;
      *(_QWORD *)(a1 + 8) = v12;
      *(_DWORD *)(a1 + 36) = result;
      --v15;
    }
    while ( v15 );
  }
  return result;
}


// --- Function: sub_14000B9B8 ---
__int64 __fastcall sub_14000B9B8(__int64 a1, __int64 a2, int a3, __int64 a4)
{
  __int64 v4; // rbx
  __int64 v8; // rbx
  __int64 v9; // rax
  char v11[4]; // [rsp+40h] [rbp-28h] BYREF
  __int64 v12; // [rsp+44h] [rbp-24h]
  __int64 v13; // [rsp+4Ch] [rbp-1Ch]
  int v14; // [rsp+54h] [rbp-14h]
  __int64 v15; // [rsp+70h] [rbp+8h] BYREF

  v4 = *(_QWORD *)(a4 + 8);
  v11[0] = 0;
  v12 = 0i64;
  v13 = 0i64;
  v14 = 0;
  v15 = a2;
  *(_QWORD *)(sub_14000C014() + 96) = v4;
  v8 = *(_QWORD *)(a1 + 56);
  *(_QWORD *)(sub_14000C014() + 104) = v8;
  v9 = sub_14000C014();
  sub_14000AE7C(
    (_BYTE *)(*(_QWORD *)(v9 + 96) + **(unsigned int **)(a4 + 56)),
    (__int64)v11,
    *(_QWORD *)(a4 + 8),
    **(_DWORD **)(a4 + 16),
    0);
  return sub_14000E1B4(a1, (int)&v15, a3, a4, (struct FH4::FuncInfo4 *)v11, 0, 0i64, 0);
}


// --- Function: sub_14000BA80 ---
__int64 __fastcall sub_14000BA80(__int64 *a1, __int64 a2)
{
  const char *v4; // rcx
  size_t v5; // rbp
  void *v6; // rsi
  void *v7; // rcx
  __int64 result; // rax

  if ( *((_BYTE *)a1 + 8) && (v4 = (const char *)*a1) != 0i64 )
  {
    v5 = strlen(v4) + 1;
    v6 = j__malloc_base(v5);
    v7 = v6;
    if ( v6 )
    {
      sub_140018BA0(v6, v5, *a1);
      v7 = 0i64;
      *(_QWORD *)a2 = v6;
      *(_BYTE *)(a2 + 8) = 1;
    }
    return sub_140012D00(v7);
  }
  else
  {
    result = *a1;
    *(_QWORD *)a2 = *a1;
    *(_BYTE *)(a2 + 8) = 0;
  }
  return result;
}


// --- Function: sub_14000BB00 ---
__int64 __fastcall sub_14000BB00(__int64 a1)
{
  __int64 result; // rax

  if ( *(_BYTE *)(a1 + 8) )
    result = sub_140012D00(*(LPVOID *)a1);
  *(_BYTE *)(a1 + 8) = 0;
  *(_QWORD *)a1 = 0i64;
  return result;
}


// --- Function: sub_14000BB28 ---
__int64 sub_14000BB28()
{
  return qword_140041330;
}


// --- Function: sub_14000BB50 ---
void __fastcall sub_14000BB50(__int64 a1)
{
  int v1; // eax
  __int64 v2; // rax
  __int64 v3; // rdx
  __int64 v4; // rcx

  if ( a1 )
  {
    if ( *(_DWORD *)a1 == -529697949 && *(_DWORD *)(a1 + 24) == 4 )
    {
      v1 = *(_DWORD *)(a1 + 32);
      if ( v1 == 429065504 || (unsigned int)(v1 - 429065505) <= 1 )
      {
        v2 = *(_QWORD *)(a1 + 48);
        if ( v2 )
        {
          v3 = *(int *)(v2 + 4);
          if ( (_DWORD)v3 )
          {
            ((void (__fastcall *)(_QWORD))(*(_QWORD *)(a1 + 56) + v3))(*(_QWORD *)(a1 + 40));
          }
          else if ( (*(_BYTE *)v2 & 0x10) != 0 )
          {
            v4 = **(_QWORD **)(a1 + 40);
            if ( v4 )
              (*(void (__fastcall **)(__int64))(*(_QWORD *)v4 + 16i64))(v4);
          }
        }
      }
    }
  }
}


// --- Function: ?_CallMemberFunction0@@YAXQEAX0@Z ---
void __fastcall _CallMemberFunction0(void *const a1, void *const a2)
{
  ((void (__fastcall *)(void *const))a2)(a1);
}


// --- Function: sub_14000BCB8 ---
void __fastcall sub_14000BCB8(_QWORD *a1, _BYTE *a2)
{
  _BYTE *v2; // rbx
  ULONG_PTR v4; // rdi
  __int64 v5; // rcx
  PVOID v6; // rax
  PVOID BaseOfImage; // [rsp+20h] [rbp-38h] BYREF
  ULONG_PTR Arguments[6]; // [rsp+28h] [rbp-30h] BYREF

  v2 = a2;
  v4 = 429065504i64;
  if ( a2 && (*a2 & 0x10) != 0 )
  {
    v5 = *a1 - 8i64;
    v2 = *(_BYTE **)(*(_QWORD *)v5 + 48i64);
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v5 + 64i64))(v5);
  }
  v6 = 0i64;
  BaseOfImage = 0i64;
  if ( v2 )
  {
    v6 = RtlPcToFileHeader(v2, &BaseOfImage);
    BaseOfImage = v6;
    if ( (*v2 & 8) != 0 || !v6 )
      v4 = 26820608i64;
  }
  Arguments[0] = v4;
  Arguments[1] = (ULONG_PTR)a1;
  Arguments[2] = (ULONG_PTR)v2;
  Arguments[3] = (ULONG_PTR)v6;
  RaiseException(0xE06D7363, 1u, 4u, Arguments);
}


// --- Function: sub_14000BD80 ---
__int64 __fastcall sub_14000BD80(PEXCEPTION_RECORD ExceptionRecord, PVOID TargetFrame, __int64 a3, __int64 a4)
{
  __int64 v8; // r12
  unsigned int *v9; // rbx
  unsigned __int64 v10; // r14
  unsigned int v11; // edi
  int v12; // eax
  unsigned __int64 v14; // rbp
  unsigned int i; // edx
  __int64 v16; // rcx
  unsigned int v17; // er8
  __int64 v18[2]; // [rsp+30h] [rbp-38h] BYREF

  _except_validate_context_record(a3);
  v8 = *(_QWORD *)(a4 + 8);
  v9 = *(unsigned int **)(a4 + 56);
  v10 = *(_QWORD *)a4 - v8;
  v11 = *(_DWORD *)(a4 + 72);
  if ( (ExceptionRecord->ExceptionFlags & 0x66) != 0 )
  {
    v14 = *(_QWORD *)(a4 + 32) - v8;
    while ( 1 )
    {
      v17 = *v9;
      if ( v11 >= *v9 )
        break;
      if ( v10 >= v9[4 * v11 + 1] && v10 < v9[4 * v11 + 2] )
      {
        if ( (ExceptionRecord->ExceptionFlags & 0x20) != 0 )
        {
          for ( i = 0; i < v17; ++i )
          {
            if ( v14 >= v9[4 * i + 1]
              && v14 < v9[4 * i + 2]
              && v9[4 * i + 4] == v9[4 * v11 + 4]
              && v9[4 * i + 3] == v9[4 * v11 + 3] )
            {
              break;
            }
          }
          if ( i != *v9 )
            return 1i64;
        }
        v16 = 2i64 * v11;
        if ( v9[4 * v11 + 4] )
        {
          if ( v14 == v9[4 * v11 + 4] && (ExceptionRecord->ExceptionFlags & 0x20) != 0 )
            return 1i64;
        }
        else
        {
          *(_DWORD *)(a4 + 72) = v11 + 1;
          LOBYTE(v16) = 1;
          ((void (__fastcall *)(__int64, PVOID))(v8 + v9[4 * v11 + 3]))(v16, TargetFrame);
        }
      }
      ++v11;
    }
  }
  else
  {
    v18[0] = (__int64)ExceptionRecord;
    v18[1] = a3;
    while ( v11 < *v9 )
    {
      if ( v10 >= v9[4 * v11 + 1] && v10 < v9[4 * v11 + 2] && v9[4 * v11 + 4] )
      {
        if ( v9[4 * v11 + 3] == 1 )
          goto LABEL_10;
        v12 = ((__int64 (__fastcall *)(__int64 *, PVOID))(v8 + v9[4 * v11 + 3]))(v18, TargetFrame);
        if ( v12 < 0 )
          return 0i64;
        if ( v12 > 0 )
        {
LABEL_10:
          if ( ExceptionRecord->ExceptionCode == -529697949 && sub_14000BB50 )
          {
            if ( (unsigned int)sub_1400292B0(&off_14002FE28) )
              sub_14000BB50((__int64)ExceptionRecord);
          }
          sub_14000F350(v8 + v9[4 * v11 + 4], TargetFrame, 1i64);
          RtlUnwindEx(
            TargetFrame,
            (PVOID)(v8 + v9[4 * v11 + 4]),
            ExceptionRecord,
            (PVOID)ExceptionRecord->ExceptionCode,
            *(PCONTEXT *)(a4 + 40),
            *(PUNWIND_HISTORY_TABLE *)(a4 + 64));
          nullsub_1();
        }
      }
      ++v11;
    }
  }
  return 1i64;
}


// --- Function: sub_14000BFDC ---
int __fastcall sub_14000BFDC(__int64 a1, __int64 a2)
{
  if ( a1 == a2 )
    return 0;
  else
    return strcmp((const char *)(a1 + 9), (const char *)(a2 + 9));
}


// --- Function: sub_14000C014 ---
__int64 sub_14000C014()
{
  __int64 result; // rax

  result = sub_14000C030();
  if ( !result )
    abort();
  return result;
}


// --- Function: sub_14000C030 ---
__int64 sub_14000C030()
{
  DWORD LastError; // edi
  __int64 Value; // rax
  __int64 v3; // rsi
  _DWORD *v4; // rax
  DWORD v5; // ecx
  _DWORD *v6; // rbp
  _DWORD *v7; // rbx

  if ( dwTlsIndex == -1 )
    return 0i64;
  LastError = GetLastError();
  Value = _vcrt_FlsGetValue(dwTlsIndex);
  v3 = 0i64;
  if ( Value != -1 )
  {
    if ( Value )
    {
      v3 = Value;
      goto LABEL_13;
    }
    if ( !(unsigned int)_vcrt_FlsSetValue(dwTlsIndex, (LPVOID)0xFFFFFFFFFFFFFFFFi64) )
      goto LABEL_13;
    v4 = j__calloc_base(1ui64, 0x80ui64);
    v5 = dwTlsIndex;
    v6 = v4;
    v7 = v4;
    if ( v4 )
    {
      if ( (unsigned int)_vcrt_FlsSetValue(dwTlsIndex, v4) )
      {
        v7[30] = -2;
        v7 = 0i64;
        v3 = (__int64)v6;
LABEL_12:
        sub_140012D00(v7);
        goto LABEL_13;
      }
      v5 = dwTlsIndex;
    }
    _vcrt_FlsSetValue(v5, 0i64);
    goto LABEL_12;
  }
LABEL_13:
  SetLastError(LastError);
  return v3;
}


// --- Function: sub_14000C194 ---
char sub_14000C194()
{
  if ( dwTlsIndex != -1 )
  {
    _vcrt_FlsFree();
    dwTlsIndex = -1;
  }
  return 1;
}


// --- Function: sub_14000C1BC ---
__int64 __fastcall sub_14000C1BC(_QWORD *a1, _QWORD *a2, __int64 a3)
{
  __int64 result; // rax

  result = *(unsigned int *)(*(int *)(a3 + 28) + *a1);
  if ( (_DWORD)result == -2 )
    return sub_14000C268(a3, a2, *a2);
  return result;
}


// --- Function: sub_14000C1E4 ---
__int64 __fastcall sub_14000C1E4(_QWORD *a1, ULONG64 *a2, __int64 a3)
{
  __int64 v4; // rcx
  __int64 v5; // rax
  __int64 v7; // [rsp+40h] [rbp+18h] BYREF

  v4 = *sub_14000B074(a1, a2, a3, &v7);
  v5 = *(int *)(a3 + 28);
  v7 = v4;
  return *(unsigned int *)(v5 + v4 + 4);
}


// --- Function: sub_14000C21C ---
__int64 __fastcall sub_14000C21C(_QWORD *a1, ULONG64 *a2, __int64 a3, int a4)
{
  __int64 v6; // rcx
  __int64 result; // rax
  __int64 v8; // [rsp+40h] [rbp+18h] BYREF

  v6 = *sub_14000B074(a1, a2, a3, &v8);
  result = *(int *)(a3 + 28);
  v8 = v6;
  if ( a4 > *(_DWORD *)(result + v6 + 4) )
    *(_DWORD *)(result + v6 + 4) = a4;
  return result;
}


// --- Function: sub_14000C258 ---
__int64 __fastcall sub_14000C258(__int64 a1, _QWORD *a2)
{
  return sub_14000C268(a1, a2, *a2);
}


// --- Function: sub_14000C260 ---
__int64 __fastcall sub_14000C260(__int64 a1, _QWORD *a2)
{
  return sub_14000C2D0(a1, a2, *a2);
}


// --- Function: sub_14000C268 ---
__int64 __fastcall sub_14000C268(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  __int64 v4; // r11
  __int64 v5; // r10
  unsigned int v6; // er8
  __int64 v7; // r9

  if ( !a1 || (v4 = *(int *)(a1 + 24), v5 = *(_QWORD *)(a2 + 8), !(v5 + v4)) )
    abort();
  v6 = *(_DWORD *)(a1 + 20);
  v7 = 0i64;
  if ( !v6 )
    return 0xFFFFFFFFi64;
  do
  {
    if ( a3 < v5 + *(int *)(v4 + 8 * v7 + v5) )
      break;
    v7 = (unsigned int)(v7 + 1);
  }
  while ( (unsigned int)v7 < v6 );
  if ( (_DWORD)v7 )
    return *(unsigned int *)(v5 + 8i64 * (unsigned int)(v7 - 1) + v4 + 4);
  else
    return 0xFFFFFFFFi64;
}


// --- Function: sub_14000C2D0 ---
__int64 __fastcall sub_14000C2D0(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  __int64 v5; // rsi
  unsigned int v6; // edi
  _BYTE *v7; // r9
  unsigned int v8; // er8
  unsigned int v9; // edx
  __int64 v10; // rcx
  _BYTE *v11; // r9
  unsigned int v12; // er11
  __int64 v13; // r10
  __int64 v14; // rcx
  _BYTE *v15; // r9
  __int64 v16; // rcx

  if ( !*(_DWORD *)(a1 + 16) )
    return 0xFFFFFFFFi64;
  v5 = *(_QWORD *)(a2 + 8);
  v6 = 0;
  v7 = (_BYTE *)(v5 + *(int *)(a1 + 16));
  v8 = 0;
  v9 = -1;
  v10 = *v7 & 0xF;
  v11 = &v7[-byte_14002FCD0[v10]];
  v12 = *((_DWORD *)v11 - 1) >> byte_14002FCD0[v10 + 16];
  if ( !v12 )
    return 0xFFFFFFFFi64;
  v13 = **(unsigned int **)(a2 + 16);
  do
  {
    v14 = *v11 & 0xF;
    v15 = &v11[-byte_14002FCD0[v14]];
    v6 += *((_DWORD *)v15 - 1) >> byte_14002FCD0[v14 + 16];
    if ( a3 < v5 + v13 + (unsigned __int64)v6 )
      break;
    ++v8;
    v16 = *v15 & 0xF;
    v11 = &v15[-byte_14002FCD0[v16]];
    v9 = (*((_DWORD *)v11 - 1) >> byte_14002FCD0[v16 + 16]) - 1;
  }
  while ( v8 < v12 );
  if ( !v8 )
    return (unsigned int)-1;
  return v9;
}


// --- Function: sub_14000C3C0 ---
__int64 __fastcall sub_14000C3C0(__int64 a1, __int64 *a2, int *a3, __int64 a4)
{
  unsigned int v8; // edi
  __int64 v9; // r15
  __int64 v10; // rdx
  __int64 v11; // r15
  __int64 v12; // rcx
  __int64 v13; // rax
  __int64 v14; // rcx
  __int64 v15; // rdx
  __int64 v16; // rbx
  __int64 v17; // rcx
  __int64 v18; // rbx
  __int64 v19; // rax
  __int64 v20; // rbx
  __int64 v21; // rcx

  v8 = 0;
  v9 = a3[1];
  if ( (_DWORD)v9 )
    v10 = v9 + GetImageBase();
  else
    v10 = 0i64;
  if ( v10 )
  {
    v11 = a3[1];
    v12 = (_DWORD)v11 ? v11 + GetImageBase() : 0i64;
    if ( *(_BYTE *)(v12 + 16) && (a3[2] || *a3 < 0) )
    {
      if ( *a3 >= 0 )
        a2 = (__int64 *)(*a2 + a3[2]);
      if ( *(char *)a3 < 0 && (*(_BYTE *)a4 & 0x10) != 0 && qword_1400412A8 )
      {
        v13 = qword_1400412A8();
        if ( !v13 || !a2 )
          abort();
        *a2 = v13;
        v14 = v13;
      }
      else if ( (*(_BYTE *)a3 & 8) != 0 )
      {
        v14 = *(_QWORD *)(a1 + 40);
        if ( !v14 || !a2 )
          abort();
        *a2 = v14;
      }
      else
      {
        if ( (*(_BYTE *)a4 & 1) == 0 )
        {
          v16 = *(int *)(a4 + 24);
          if ( (_DWORD)v16 )
            v17 = v16 + GetThrowImageBase();
          else
            v17 = 0i64;
          if ( v17 )
          {
            if ( !*(_QWORD *)(a1 + 40)
              || !a2
              || ((v20 = *(int *)(a4 + 24), !(_DWORD)v20) ? (v21 = 0i64) : (v21 = v20 + GetThrowImageBase()), !v21) )
            {
              abort();
            }
            return (unsigned int)((*(_BYTE *)a4 & 4) != 0) + 1;
          }
          else
          {
            if ( !*(_QWORD *)(a1 + 40) || !a2 )
              abort();
            v18 = *(int *)(a4 + 20);
            v19 = _AdjustPointer(*(_QWORD *)(a1 + 40), a4 + 8);
            sub_140029770(a2, v19, v18);
          }
          return v8;
        }
        v15 = *(_QWORD *)(a1 + 40);
        if ( !v15 || !a2 )
          abort();
        sub_140029770(a2, v15, *(int *)(a4 + 20));
        if ( *(_DWORD *)(a4 + 20) != 8 || !*a2 )
          return v8;
        v14 = *a2;
      }
      *a2 = _AdjustPointer(v14, a4 + 8);
      return v8;
    }
  }
  return 0i64;
}


// --- Function: sub_14000C5B4 ---
__int64 __fastcall sub_14000C5B4(__int64 a1, __int64 *a2, __int64 a3, __int64 a4)
{
  unsigned int v8; // edi
  __int64 v9; // r15
  __int64 v10; // rdx
  __int64 v11; // r15
  __int64 v12; // rcx
  __int64 v13; // rax
  __int64 v14; // rcx
  __int64 v15; // rdx
  __int64 v16; // rbx
  __int64 v17; // rcx
  __int64 v18; // rbx
  __int64 v19; // rax
  __int64 v20; // rbx
  __int64 v21; // rcx

  v8 = 0;
  v9 = *(int *)(a3 + 8);
  if ( (_DWORD)v9 )
    v10 = v9 + GetImageBase();
  else
    v10 = 0i64;
  if ( v10 )
  {
    v11 = *(int *)(a3 + 8);
    v12 = (_DWORD)v11 ? v11 + GetImageBase() : 0i64;
    if ( *(_BYTE *)(v12 + 16) && (*(_DWORD *)(a3 + 12) || *(int *)(a3 + 4) < 0) )
    {
      if ( *(int *)(a3 + 4) >= 0 )
        a2 = (__int64 *)(*a2 + *(unsigned int *)(a3 + 12));
      if ( *(char *)(a3 + 4) < 0 && (*(_BYTE *)a4 & 0x10) != 0 && qword_1400412A8 )
      {
        v13 = qword_1400412A8();
        if ( !v13 || !a2 )
          abort();
        *a2 = v13;
        v14 = v13;
      }
      else if ( (*(_BYTE *)(a3 + 4) & 8) != 0 )
      {
        v14 = *(_QWORD *)(a1 + 40);
        if ( !v14 || !a2 )
          abort();
        *a2 = v14;
      }
      else
      {
        if ( (*(_BYTE *)a4 & 1) == 0 )
        {
          v16 = *(int *)(a4 + 24);
          if ( (_DWORD)v16 )
            v17 = v16 + GetThrowImageBase();
          else
            v17 = 0i64;
          if ( v17 )
          {
            if ( !*(_QWORD *)(a1 + 40)
              || !a2
              || ((v20 = *(int *)(a4 + 24), !(_DWORD)v20) ? (v21 = 0i64) : (v21 = v20 + GetThrowImageBase()), !v21) )
            {
              abort();
            }
            return (unsigned int)((*(_BYTE *)a4 & 4) != 0) + 1;
          }
          else
          {
            if ( !*(_QWORD *)(a1 + 40) || !a2 )
              abort();
            v18 = *(int *)(a4 + 20);
            v19 = _AdjustPointer(*(_QWORD *)(a1 + 40), a4 + 8);
            sub_140029770(a2, v19, v18);
          }
          return v8;
        }
        v15 = *(_QWORD *)(a1 + 40);
        if ( !v15 || !a2 )
          abort();
        sub_140029770(a2, v15, *(int *)(a4 + 20));
        if ( *(_DWORD *)(a4 + 20) != 8 || !*a2 )
          return v8;
        v14 = *a2;
      }
      *a2 = _AdjustPointer(v14, a4 + 8);
      return v8;
    }
  }
  return 0i64;
}


// --- Function: sub_14000C7AC ---
__int64 __fastcall sub_14000C7AC(__int64 a1, __int64 *a2, int *a3, __int64 a4)
{
  __int64 v6; // rbx
  __int64 *v7; // rdi
  __int64 result; // rax
  __int64 v9; // r14
  __int64 v10; // rsi
  __int64 v11; // r14
  __int64 v12; // rsi

  v6 = 0i64;
  if ( *a3 >= 0 )
    v7 = (__int64 *)(*a2 + a3[2]);
  else
    v7 = a2;
  result = (unsigned int)sub_14000C3C0(a1, a2, a3, a4) - 1;
  if ( (_DWORD)result )
  {
    if ( (_DWORD)result == 1 )
    {
      v9 = _AdjustPointer(*(_QWORD *)(a1 + 40), a4 + 8);
      v10 = *(int *)(a4 + 24);
      if ( (_DWORD)v10 )
        v6 = GetThrowImageBase() + v10;
      return unknown_libname_14(v7, v6, v9, 1i64);
    }
  }
  else
  {
    v11 = _AdjustPointer(*(_QWORD *)(a1 + 40), a4 + 8);
    v12 = *(int *)(a4 + 24);
    if ( (_DWORD)v12 )
      v6 = GetThrowImageBase() + v12;
    return unknown_libname_13(v7, v6, v11);
  }
  return result;
}


// --- Function: sub_14000C86C ---
__int64 __fastcall sub_14000C86C(__int64 a1, __int64 *a2, __int64 a3, __int64 a4)
{
  __int64 v6; // rbx
  __int64 *v7; // rdi
  __int64 result; // rax
  __int64 v9; // r14
  __int64 v10; // rsi
  __int64 v11; // r14
  __int64 v12; // rsi

  v6 = 0i64;
  if ( *(int *)(a3 + 4) >= 0 )
    v7 = (__int64 *)(*a2 + *(unsigned int *)(a3 + 12));
  else
    v7 = a2;
  result = (unsigned int)sub_14000C5B4(a1, a2, a3, a4) - 1;
  if ( (_DWORD)result )
  {
    if ( (_DWORD)result == 1 )
    {
      v9 = _AdjustPointer(*(_QWORD *)(a1 + 40), a4 + 8);
      v10 = *(int *)(a4 + 24);
      if ( (_DWORD)v10 )
        v6 = GetThrowImageBase() + v10;
      return unknown_libname_14(v7, v6, v9, 1i64);
    }
  }
  else
  {
    v11 = _AdjustPointer(*(_QWORD *)(a1 + 40), a4 + 8);
    v12 = *(int *)(a4 + 24);
    if ( (_DWORD)v12 )
      v6 = GetThrowImageBase() + v12;
    return unknown_libname_13(v7, v6, v11);
  }
  return result;
}


// --- Function: sub_14000C930 ---
void __fastcall sub_14000C930(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct _s_FuncInfo *a5,
        struct _s_HandlerType *a6,
        __int64 a7,
        __int64 a8,
        int a9,
        int a10,
        int a11,
        char a12)
{
  __int64 *v15; // rax
  unsigned __int64 *v16; // r15
  struct _s_HandlerType *v17; // rbp
  __int64 dispOfHandler; // rbx
  int v19; // edi
  int v20; // esi
  __int64 ImageBase; // rax
  __int64 v22; // [rsp+A8h] [rbp+10h] BYREF
  struct _CONTEXT *v23; // [rsp+B0h] [rbp+18h]

  v23 = a3;
  v15 = sub_14000B074(a2, (ULONG64 *)a4, (__int64)a5, &v22);
  v16 = (unsigned __int64 *)v15;
  v17 = a6;
  if ( a7 )
    sub_14000C7AC((__int64)a1, v15, (int *)a6, a7);
  dispOfHandler = v17->dispOfHandler;
  v19 = *(_DWORD *)(a8 + 8);
  v20 = *(_DWORD *)a8;
  ImageBase = GetImageBase();
  __FrameHandler3::UnwindNestedFrames(a2, a1, v23, v16, (void *)(dispOfHandler + ImageBase), a5, v20, v19, v17, a4, a12);
}


// --- Function: sub_14000CA08 ---
void __fastcall sub_14000CA08(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct FH4::FuncInfo4 *a5,
        struct FH4::HandlerType4 *a6,
        __int64 a7,
        __int64 a8,
        int a9,
        int a10,
        int a11,
        char a12)
{
  __int64 *EstablisherFrame; // rax
  unsigned __int64 *v16; // r15
  struct FH4::HandlerType4 *v17; // rbp
  __int64 v18; // rbx
  int v19; // edi
  int v20; // esi
  __int64 ImageBase; // rax
  unsigned __int64 v22; // [rsp+A8h] [rbp+10h] BYREF
  struct _CONTEXT *v23; // [rsp+B0h] [rbp+18h]

  v23 = a3;
  EstablisherFrame = (__int64 *)__FrameHandler4::GetEstablisherFrame(a2, a4, a5, &v22);
  v16 = (unsigned __int64 *)EstablisherFrame;
  v17 = a6;
  if ( a7 )
    sub_14000C86C((__int64)a1, EstablisherFrame, (__int64)a6, a7);
  v18 = *((int *)v17 + 4);
  v19 = *(_DWORD *)(a8 + 8);
  v20 = *(_DWORD *)a8;
  ImageBase = GetImageBase();
  __FrameHandler4::UnwindNestedFrames(a2, a1, v23, v16, (void *)(v18 + ImageBase), a5, v20, v19, v17, a4, a12);
}


// --- Function: sub_14000CAE0 ---
__int64 __fastcall sub_14000CAE0(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct _s_FuncInfo *a5,
        char a6,
        int a7,
        __int64 a8)
{
  unsigned __int64 *v8; // r12
  __ehstate_t HandlerSearchState; // eax
  int v12; // ebx
  unsigned int magicNumber; // eax
  __int64 result; // rax
  unsigned int v15; // eax
  __int64 v16; // rbx
  unsigned int v17; // eax
  unsigned int v18; // er15
  __int64 v19; // r9
  __int64 v20; // rax
  __int64 v21; // r8
  __m128i v22; // xmm0
  __int64 v23; // rcx
  __int64 v24; // rcx
  __int64 v25; // r12
  unsigned __int64 v26; // xmm0_8
  __int64 pCatchableTypeArray; // rbx
  __int64 v28; // rbx
  int v29; // er13
  int *v30; // rax
  __int64 v31; // rbx
  __int64 v32; // rbx
  __int64 v33; // rbx
  __int64 dispESTypeList; // rbx
  __int64 v35; // rdx
  unsigned __int64 *v36; // rax
  int v37; // [rsp+50h] [rbp-B0h]
  char v38; // [rsp+60h] [rbp-A0h]
  int v39; // [rsp+64h] [rbp-9Ch]
  int *v41; // [rsp+70h] [rbp-90h]
  __int64 v43; // [rsp+80h] [rbp-80h]
  int v44[2]; // [rsp+88h] [rbp-78h] BYREF
  unsigned __int64 v45; // [rsp+90h] [rbp-70h]
  __int64 v46; // [rsp+98h] [rbp-68h]
  __int64 v47[2]; // [rsp+A0h] [rbp-60h] BYREF
  int v48; // [rsp+B0h] [rbp-50h]
  __int64 v49[2]; // [rsp+B8h] [rbp-48h] BYREF
  __m128i v50; // [rsp+C8h] [rbp-38h]
  __m128i v51; // [rsp+D8h] [rbp-28h] BYREF
  unsigned int v52; // [rsp+F0h] [rbp-10h]
  struct _s_HandlerType v53; // [rsp+F8h] [rbp-8h] BYREF

  v8 = a2;
  *(_QWORD *)v44 = a8;
  v38 = 0;
  HandlerSearchState = __FrameHandler3::GetHandlerSearchState(a2, a4, a5);
  v39 = HandlerSearchState;
  v12 = HandlerSearchState;
  if ( HandlerSearchState < -1 || HandlerSearchState >= a5->maxState )
    goto LABEL_58;
  if ( a1->ExceptionCode == -529697949 && a1->NumberParameters == 4 )
  {
    magicNumber = a1->params.magicNumber;
    if ( (magicNumber == 429065504 || magicNumber - 429065505 <= 1) && !a1->params.pThrowInfo )
    {
      result = sub_14000C014();
      if ( !*(_QWORD *)(result + 32) )
        return result;
      a1 = *(struct EHExceptionRecord **)(sub_14000C014() + 32);
      v38 = 1;
      a3 = *(struct _CONTEXT **)(sub_14000C014() + 40);
      SetThrowImageBase(a1->params.pThrowImageBase);
      if ( !a1 )
        goto LABEL_58;
      if ( a1->ExceptionCode == -529697949 && a1->NumberParameters == 4 )
      {
        v15 = a1->params.magicNumber;
        if ( (v15 == 429065504 || v15 - 429065505 <= 1) && !a1->params.pThrowInfo )
          goto LABEL_58;
      }
      if ( *(_QWORD *)(sub_14000C014() + 56) )
      {
        v16 = *(_QWORD *)(sub_14000C014() + 56);
        *(_QWORD *)(sub_14000C014() + 56) = 0i64;
        if ( !(unsigned __int8)sub_14000EF74(a1, v16) )
        {
          if ( (unsigned __int8)sub_14000F05C(v16) )
          {
            sub_14000BB50((__int64)a1);
            sub_14000E3A4(v47);
            sub_14000BCB8(v47, &_TI2_AVbad_exception_std__);
            __debugbreak();
          }
          sub_140015F6C();
        }
        v12 = v39;
      }
    }
  }
  v49[1] = a4->ImageBase;
  v49[0] = (__int64)a5;
  if ( a1->ExceptionCode == -529697949
    && a1->NumberParameters == 4
    && ((v17 = a1->params.magicNumber, v17 == 429065504) || v17 - 429065505 <= 1) )
  {
    if ( a5->nTryBlocks )
    {
      sub_14000B180(&v51, (__int64)v49, v12, (__int64)a4, (__int64)a5);
      v50 = v51;
      if ( _mm_cvtsi128_si32(_mm_srli_si128(v51, 8)) < v52 )
      {
        v18 = v50.m128i_u32[2];
        v19 = v51.m128i_i64[0];
        v43 = v51.m128i_i64[0];
        do
        {
          v20 = *(_QWORD *)(v19 + 8);
          v21 = *(int *)(*(_QWORD *)v50.m128i_i64[0] + 16i64) + 20i64 * v18;
          v22 = *(__m128i *)(v21 + v20);
          v23 = *(int *)(v21 + v20 + 16);
          v48 = *(_DWORD *)(v21 + v20 + 16);
          *(__m128i *)v47 = v22;
          if ( _mm_cvtsi128_si32(v22) <= v12 && v12 <= v22.m128i_i32[1] )
          {
            v24 = a4->ImageBase + v23;
            v25 = 0i64;
            v26 = _mm_srli_si128(v22, 8).m128i_u64[0];
            v46 = v24;
            v45 = HIDWORD(v26);
            if ( HIDWORD(v26) )
            {
              while ( 1 )
              {
                v53 = *(struct _s_HandlerType *)(v24 + 20 * v25);
                pCatchableTypeArray = a1->params.pThrowInfo->pCatchableTypeArray;
                v41 = (int *)(pCatchableTypeArray + GetThrowImageBase() + 4);
                v28 = a1->params.pThrowInfo->pCatchableTypeArray;
                v29 = *(_DWORD *)(GetThrowImageBase() + v28);
                if ( v29 > 0 )
                  break;
LABEL_34:
                v25 = (unsigned int)(v25 + 1);
                if ( (_DWORD)v25 == (_DWORD)v45 )
                {
                  v12 = v39;
                  v19 = v43;
                  goto LABEL_38;
                }
                v24 = v46;
              }
              v30 = v41;
              while ( 1 )
              {
                v31 = *v30;
                v32 = GetThrowImageBase() + v31;
                if ( (unsigned int)sub_14000DA74(&v53, v32, a1->params.pThrowInfo) )
                  break;
                --v29;
                v30 = ++v41;
                if ( v29 <= 0 )
                  goto LABEL_34;
              }
              v8 = a2;
              LOBYTE(v37) = v38;
              sub_14000C930(a1, a2, a3, a4, a5, &v53, v32, (__int64)v47, a7, v44[0], v37, a6);
              v19 = v43;
              v12 = v39;
            }
            else
            {
LABEL_38:
              v8 = a2;
            }
          }
          ++v18;
        }
        while ( v18 < v52 );
      }
    }
    if ( (*(_DWORD *)a5 & 0x1FFFFFFFu) >= 0x19930521 )
    {
      if ( (v33 = a5->dispESTypeList, (_DWORD)v33) && v33 + GetImageBase()
        || (a5->EHFlags & 4) != 0 && !__FrameHandler3::ExecutionInCatch(a4, a5) )
      {
        if ( (a5->EHFlags & 4) != 0 )
        {
          *(_QWORD *)(sub_14000C014() + 32) = a1;
          *(_QWORD *)(sub_14000C014() + 40) = a3;
          sub_140015F6C();
        }
        dispESTypeList = a5->dispESTypeList;
        if ( (_DWORD)dispESTypeList )
          v35 = dispESTypeList + GetImageBase();
        else
          v35 = 0i64;
        if ( !(unsigned __int8)sub_14000EF74(a1, v35) )
        {
          v36 = sub_14000B074(v8, (ULONG64 *)a4, (__int64)a5, v44);
          __FrameHandler3::UnwindNestedFrames(v8, a1, a3, v36, 0i64, a5, -1, -1, 0i64, a4, a6);
        }
      }
    }
  }
  else if ( a5->nTryBlocks )
  {
    if ( a6 )
      goto LABEL_58;
    sub_14000D508(a1, a5, v12, a7, a8);
  }
  result = sub_14000C014();
  if ( *(_QWORD *)(result + 56) )
LABEL_58:
    abort();
  return result;
}


// --- Function: sub_14000D508 ---
void __fastcall sub_14000D508(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct _s_FuncInfo *a5,
        int a6,
        int a7,
        int a8)
{
  PVOID v12; // rbx
  unsigned int v13; // ebx
  __int64 v14; // r9
  __int64 v15; // rax
  __int64 v16; // r8
  __m128i v17; // xmm0
  __int64 v18; // rdx
  struct _s_HandlerType *v19; // r15
  __int64 dispType; // r12
  __int64 v21; // r12
  __int64 v22; // rax
  int v23; // [rsp+50h] [rbp-A8h]
  __int64 v24[2]; // [rsp+60h] [rbp-98h] BYREF
  __m128i v25; // [rsp+70h] [rbp-88h]
  __int64 v26[2]; // [rsp+80h] [rbp-78h] BYREF
  int v27; // [rsp+90h] [rbp-68h]
  __m128i v28; // [rsp+98h] [rbp-60h] BYREF
  unsigned int v29; // [rsp+B0h] [rbp-48h]
  __int64 v30; // [rsp+100h] [rbp+8h]

  if ( a1->ExceptionCode != -2147483645 )
  {
    if ( !*(_QWORD *)(sub_14000C014() + 16)
      || (v12 = EncodePointer(0i64), *(PVOID *)(sub_14000C014() + 16) == v12)
      || a1->ExceptionCode == -532459699
      || a1->ExceptionCode == -532462766
      || !(unsigned int)sub_14000AD70(&a1->ExceptionCode, (__int64)a2, (__int64)a3) )
    {
      v24[1] = a4->ImageBase;
      v24[0] = (__int64)a5;
      if ( !a5->nTryBlocks )
        abort();
      sub_14000B180(&v28, (__int64)v24, a6, (__int64)a4, (__int64)a5);
      v25 = v28;
      if ( _mm_cvtsi128_si32(_mm_srli_si128(v28, 8)) < v29 )
      {
        v13 = v25.m128i_u32[2];
        v14 = v28.m128i_i64[0];
        v30 = v28.m128i_i64[0];
        do
        {
          v15 = *(_QWORD *)(v14 + 8);
          v16 = *(int *)(*(_QWORD *)v25.m128i_i64[0] + 16i64) + 20i64 * v13;
          v17 = *(__m128i *)(v16 + v15);
          v18 = *(int *)(v16 + v15 + 16);
          v27 = *(_DWORD *)(v16 + v15 + 16);
          *(__m128i *)v26 = v17;
          if ( _mm_cvtsi128_si32(v17) <= a6 && a6 <= v17.m128i_i32[1] )
          {
            if ( (v19 = (struct _s_HandlerType *)(v18
                                                + 20 * HIDWORD(_mm_srli_si128(v17, 8).m128i_u64[0])
                                                + a4->ImageBase
                                                - 20),
                  dispType = v19->dispType,
                  !(_DWORD)dispType)
              || !(dispType + GetImageBase())
              || ((v21 = v19->dispType, !(_DWORD)v21) ? (v22 = 0i64) : (v22 = v21 + GetImageBase()),
                  !*(_BYTE *)(v22 + 16)) )
            {
              if ( (v19->adjectives & 0x40) == 0 )
              {
                LOBYTE(v23) = 1;
                sub_14000C930(a1, a2, a3, a4, a5, v19, 0i64, (__int64)v26, a7, a8, v23, 0);
              }
            }
          }
          v14 = v30;
          ++v13;
        }
        while ( v13 < v29 );
      }
    }
  }
}


// --- Function: sub_14000D76C ---
__int64 __fastcall sub_14000D76C(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct FH4::FuncInfo4 *a5,
        int a6,
        int a7,
        __int64 a8)
{
  bool v8; // zf
  __int64 result; // rax
  PVOID v13; // rbx
  __int64 v14; // xmm1_8
  int v15; // ebx
  __int64 v16; // rdx
  __int64 v17; // rcx
  __int64 v18; // r8
  __int64 v19; // r9
  __int64 v20; // rbx
  __int64 v21; // rbx
  __int64 v22; // rdx
  __int64 v23; // rcx
  __int64 v24; // r8
  __int64 v25; // r9
  __int64 v26; // rbx
  __int64 v27; // rax
  _BYTE *v28; // r10
  __int64 v29; // rcx
  __int64 v30; // r9
  int v31; // eax
  __int64 v32; // rcx
  __int64 v33; // r8
  _BYTE *v34; // rdx
  __int64 v35; // rcx
  _DWORD *v36; // r10
  int v37; // [rsp+50h] [rbp-B0h]
  unsigned int v38; // [rsp+60h] [rbp-A0h]
  __int64 v40[2]; // [rsp+78h] [rbp-88h] BYREF
  unsigned __int64 *v41; // [rsp+88h] [rbp-78h]
  __m128i v42; // [rsp+90h] [rbp-70h] BYREF
  unsigned int v43; // [rsp+A8h] [rbp-58h]
  int v44; // [rsp+B0h] [rbp-50h] BYREF
  __int64 v45; // [rsp+B8h] [rbp-48h]
  __int64 v46; // [rsp+C0h] [rbp-40h]
  char v47[8]; // [rsp+C8h] [rbp-38h] BYREF
  int v48; // [rsp+D0h] [rbp-30h]
  int v49[10]; // [rsp+100h] [rbp+0h] BYREF

  v8 = a1->ExceptionCode == -2147483645;
  result = a8;
  v41 = a2;
  if ( !v8 )
  {
    if ( !*(_QWORD *)(sub_14000C014() + 16)
      || (v13 = EncodePointer(0i64), *(PVOID *)(sub_14000C014() + 16) == v13)
      || a1->ExceptionCode == -532459699
      || a1->ExceptionCode == -532462766
      || (result = sub_14000ADC4(&a1->ExceptionCode, (__int64)a2, (__int64)a3), !(_DWORD)result) )
    {
      sub_14000E284(v49, a5, a4->ImageBase);
      if ( !v49[0] )
        abort();
      sub_14000B2B8((__int128 *)v42.m128i_i8, v49, a6);
      v14 = v42.m128i_i64[0];
      result = (unsigned int)_mm_cvtsi128_si32(_mm_srli_si128(v42, 8));
      *(__m128i *)v40 = v42;
      if ( (unsigned int)result < v43 )
      {
        v38 = v40[1];
        do
        {
          *(_OWORD *)v40 = *(_OWORD *)(v14 + 24);
          if ( SLODWORD(v40[0]) <= a6 && a6 <= SHIDWORD(v40[0]) )
          {
            sub_14000E200((FH4::HandlerMap4 *)&v44);
            v45 = v46;
            FH4::HandlerMap4::DecompHandler((FH4::HandlerMap4 *)&v44);
            v15 = v44;
            v45 = v46;
            FH4::HandlerMap4::DecompHandler((FH4::HandlerMap4 *)&v44);
            v20 = (unsigned int)(v15 - 1);
            if ( (_DWORD)v20 )
            {
              do
              {
                FH4::HandlerMap4::DecompHandler((FH4::HandlerMap4 *)&v44);
                --v20;
              }
              while ( v20 );
            }
            v21 = v48;
            if ( !v48
              || !(v21 + GetImageBase(v17, v16, v18, v19))
              || ((v26 = v48) == 0 ? (v27 = 0i64) : (v27 = v26 + GetImageBase(v23, v22, v24, v25)), !*(_BYTE *)(v27 + 16)) )
            {
              if ( (v47[4] & 0x40) == 0 )
              {
                LOBYTE(v37) = 1;
                sub_14000CA08(a1, v41, a3, a4, a5, (struct FH4::HandlerType4 *)v47, 0i64, (__int64)v40, a7, a8, v37, 0);
              }
            }
          }
          v28 = *(_BYTE **)(v14 + 8);
          v29 = *v28 & 0xF;
          v30 = byte_14002FCD0[v29];
          v31 = *(_DWORD *)&v28[-v30 - 4] >> byte_14002FCD0[v29 + 16];
          *(_QWORD *)(v14 + 8) = &v28[-v30];
          *(_DWORD *)(v14 + 24) = v31;
          v32 = v28[-v30] & 0xF;
          v33 = byte_14002FCD0[v32];
          v34 = &v28[-v33 - v30];
          *(_DWORD *)(v14 + 28) = *((_DWORD *)v34 - 1) >> byte_14002FCD0[v32 + 16];
          *(_QWORD *)(v14 + 8) = v34;
          v35 = *v34 & 0xF;
          v36 = &v28[-byte_14002FCD0[v35] - v33 - v30];
          *(_DWORD *)(v14 + 32) = *(v36 - 1) >> byte_14002FCD0[v35 + 16];
          result = (__int64)(v36 + 1);
          *(_QWORD *)(v14 + 8) = v36;
          *(_DWORD *)(v14 + 36) = *v36;
          *(_QWORD *)(v14 + 8) = v36 + 1;
          ++v38;
        }
        while ( v38 < v43 );
      }
    }
  }
  return result;
}


// --- Function: sub_14000DA74 ---
__int64 __fastcall sub_14000DA74(__int64 a1, __int64 a2, _BYTE *a3, __int64 a4)
{
  __int64 v4; // rbx
  unsigned int v5; // edi
  __int64 v9; // rdx
  __int64 v10; // rcx
  __int64 v11; // r8
  __int64 v12; // r9
  __int64 v13; // rbx
  __int64 v14; // rcx
  __int64 v15; // rbp
  __int64 v16; // rbx
  __int64 v17; // rdx
  __int64 v18; // rcx
  __int64 v19; // r8
  __int64 v20; // r9
  __int64 v21; // rbx
  __int64 v22; // rbp
  __int64 v23; // rbx
  __int64 ThrowImageBase; // rax

  v4 = *(int *)(a1 + 4);
  v5 = 0;
  if ( !(_DWORD)v4 )
    return 1i64;
  v12 = v4 + GetImageBase(a1, a2, a3, a4);
  if ( !v12 )
    return 1i64;
  v13 = *(int *)(a1 + 4);
  v14 = (_DWORD)v13 ? v13 + GetImageBase(v10, v9, v11, v12) : 0i64;
  if ( !*(_BYTE *)(v14 + 16) || *(char *)a1 < 0 && (*(_BYTE *)a2 & 0x10) != 0 )
    return 1i64;
  v15 = *(int *)(a1 + 4);
  if ( (_DWORD)v15 )
    v16 = GetImageBase(v14, v9, v11, v12) + v15;
  else
    v16 = 0i64;
  v18 = GetThrowImageBase() + *(int *)(a2 + 4);
  if ( v16 != v18 )
  {
    v21 = *(int *)(a1 + 4);
    v22 = (_DWORD)v21 ? v21 + GetImageBase(v18, v17, v19, v20) : 0i64;
    v23 = *(int *)(a2 + 4);
    ThrowImageBase = GetThrowImageBase();
    if ( strcmp((const char *)(v22 + 16), (const char *)(ThrowImageBase + v23 + 16)) )
      return 0i64;
  }
  if ( ((*(_BYTE *)a2 & 2) == 0 || (*(_BYTE *)a1 & 8) != 0)
    && ((*a3 & 1) == 0 || (*(_BYTE *)a1 & 1) != 0)
    && ((*a3 & 4) == 0 || (*(_BYTE *)a1 & 4) != 0)
    && ((*a3 & 2) == 0 || (*(_BYTE *)a1 & 2) != 0) )
  {
    return 1;
  }
  return v5;
}


// --- Function: sub_14000DB94 ---
__int64 __fastcall sub_14000DB94(__int64 a1, __int64 a2, _BYTE *a3, __int64 a4)
{
  __int64 v4; // rbx
  unsigned int v5; // edi
  __int64 v9; // rdx
  __int64 v10; // rcx
  __int64 v11; // r8
  __int64 v12; // r9
  __int64 v13; // rbx
  __int64 v14; // rcx
  _BYTE *v15; // rbx
  __int64 v16; // r14
  __int64 v17; // rbp
  __int64 v18; // rdx
  __int64 v19; // rcx
  __int64 v20; // r8
  __int64 v21; // r9
  __int64 v22; // rbx
  __int64 v23; // rbp
  __int64 v24; // rbx
  __int64 ThrowImageBase; // rax
  _BYTE *v27; // rsi

  v4 = *(int *)(a1 + 8);
  v5 = 0;
  if ( (_DWORD)v4 )
  {
    v12 = v4 + GetImageBase(a1, a2, a3, a4);
    if ( v12 )
    {
      v13 = *(int *)(a1 + 8);
      v14 = (_DWORD)v13 ? v13 + GetImageBase(v10, v9, v11, v12) : 0i64;
      if ( *(_BYTE *)(v14 + 16) )
      {
        v15 = (_BYTE *)(a1 + 4);
        if ( *(char *)(a1 + 4) >= 0 || (*(_BYTE *)a2 & 0x10) == 0 )
        {
          v16 = *(int *)(a1 + 8);
          if ( (_DWORD)v16 )
            v17 = v16 + GetImageBase(v14, v9, v11, v12);
          else
            v17 = 0i64;
          v19 = GetThrowImageBase() + *(int *)(a2 + 4);
          if ( v17 != v19 )
          {
            v22 = *(int *)(a1 + 8);
            if ( (_DWORD)v22 )
              v23 = v22 + GetImageBase(v19, v18, v20, v21);
            else
              v23 = 0i64;
            v24 = *(int *)(a2 + 4);
            ThrowImageBase = GetThrowImageBase();
            if ( strcmp((const char *)(v23 + 16), (const char *)(ThrowImageBase + v24 + 16)) )
              return 0i64;
            v15 = (_BYTE *)(a1 + 4);
          }
          if ( (*(_BYTE *)a2 & 2) != 0 )
          {
            if ( (*v15 & 8) == 0 )
              return v5;
            v27 = (_BYTE *)(a1 + 4);
          }
          else
          {
            v27 = v15;
          }
          if ( ((*a3 & 1) == 0 || (*v15 & 1) != 0)
            && ((*a3 & 4) == 0 || (*v15 & 4) != 0)
            && ((*a3 & 2) == 0 || (*v27 & 2) != 0) )
          {
            return 1;
          }
          return v5;
        }
      }
    }
  }
  return 1i64;
}


// --- Function: sub_14000DCD4 ---
__int64 __fastcall sub_14000DCD4(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct _s_FuncInfo *a5,
        int a6,
        __int64 a7,
        char a8)
{
  __int64 v12; // rax
  __int64 v13; // r9
  __int64 v14; // rdx
  __int64 v15; // rcx
  __int64 v16; // r8
  bool v17; // zf
  __ehstate_t v18; // eax
  unsigned __int64 *pExceptionObject; // rcx
  __ehstate_t pThrowImageBase; // er9
  __int64 dispESTypeList; // rbp
  __int64 pForwardCompat; // rbp
  __int64 ThrowImageBase; // rax

  _except_validate_context_record(a3);
  v12 = sub_14000C014();
  v14 = 2147483689i64;
  v15 = 0x1FFFFFFFi64;
  v16 = 2147483686i64;
  if ( *(_DWORD *)(v12 + 64) || a1->ExceptionCode == -529697949 )
    goto LABEL_10;
  if ( a1->ExceptionCode != -2147483607 )
  {
    v17 = a1->ExceptionCode == -2147483610;
LABEL_7:
    if ( v17 )
      goto LABEL_10;
    goto LABEL_8;
  }
  if ( a1->NumberParameters == 15 )
  {
    v17 = *(_QWORD *)&a1[1].params.magicNumber == 429065504i64;
    goto LABEL_7;
  }
LABEL_8:
  if ( (*(_DWORD *)a5 & 0x1FFFFFFFu) >= 0x19930522 && (a5->EHFlags & 1) != 0 )
    return 1i64;
LABEL_10:
  if ( (a1->ExceptionFlags & 0x66) != 0 )
  {
    if ( !a5->maxState || a6 )
      return 1i64;
    if ( (a1->ExceptionFlags & 0x20) != 0 )
    {
      if ( a1->ExceptionCode == -2147483610 )
      {
        v18 = sub_14000C268((__int64)a5, (__int64)a4, a4->TargetIp);
        if ( v18 >= -1 && v18 < a5->maxState )
        {
          pExceptionObject = a2;
LABEL_18:
          sub_14000EA44(pExceptionObject);
          return 1i64;
        }
        goto LABEL_39;
      }
      if ( a1->ExceptionCode == -2147483607 )
      {
        pThrowImageBase = (__ehstate_t)a1->params.pThrowImageBase;
        if ( pThrowImageBase >= -1 && pThrowImageBase < a5->maxState )
        {
          pExceptionObject = (unsigned __int64 *)a1->params.pExceptionObject;
          goto LABEL_18;
        }
LABEL_39:
        abort();
      }
    }
    __FrameHandler3::FrameUnwindToEmptyState(a2, a4, a5);
    return 1i64;
  }
  if ( !a5->nTryBlocks )
  {
    if ( (*(_DWORD *)a5 & 0x1FFFFFFFu) < 0x19930521 || (dispESTypeList = a5->dispESTypeList, !(_DWORD)dispESTypeList) )
    {
LABEL_29:
      if ( (*(_DWORD *)a5 & 0x1FFFFFFFu) < 0x19930522 || (a5->EHFlags & 4) == 0 )
        return 1i64;
      goto LABEL_31;
    }
    if ( !(dispESTypeList + GetImageBase(0x1FFFFFFFi64, 2147483689i64, 2147483686i64, v13)) )
    {
      v15 = 0x1FFFFFFFi64;
      goto LABEL_29;
    }
  }
LABEL_31:
  if ( a1->ExceptionCode == -529697949 && a1->NumberParameters >= 3 && a1->params.magicNumber > 0x19930522 )
  {
    pForwardCompat = a1->params.pThrowInfo->pForwardCompat;
    if ( (_DWORD)pForwardCompat )
    {
      ThrowImageBase = GetThrowImageBase(v15, v14, v16);
      if ( pForwardCompat + ThrowImageBase )
        return ((__int64 (__fastcall *)(struct EHExceptionRecord *, unsigned __int64 *, struct _CONTEXT *, struct _xDISPATCHER_CONTEXT *, struct _s_FuncInfo *, int, __int64, _DWORD))(pForwardCompat + ThrowImageBase))(
                 a1,
                 a2,
                 a3,
                 a4,
                 a5,
                 a6,
                 a7,
                 (unsigned __int8)a8);
    }
  }
  sub_14000CAE0(a1, a2, a3, a4, a5, a8, a6, a7);
  return 1i64;
}


// --- Function: sub_14000DF04 ---
__int64 __fastcall sub_14000DF04(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        __int64 a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct FH4::FuncInfo4 *a5,
        int a6,
        __int64 a7,
        char a8)
{
  int v12; // ebp
  _BYTE *v13; // rdx
  int v14; // er9
  _BYTE *v15; // r8
  void *pExceptionObject; // rcx
  int pThrowImageBase; // er9
  _BYTE *v18; // rdx
  __int64 v19; // rdx
  __int64 v20; // rcx
  __int64 v21; // r8
  __int64 pForwardCompat; // r14
  __int64 ThrowImageBase; // rax
  int v25[12]; // [rsp+50h] [rbp-48h] BYREF

  _except_validate_context_record(a3);
  v12 = 0;
  if ( !*(_DWORD *)(sub_14000C014() + 64) && a1->ExceptionCode != -529697949 )
  {
    if ( a1->ExceptionCode != -2147483607 )
      goto LABEL_6;
    if ( a1->NumberParameters != 15 )
      goto LABEL_7;
    if ( *(_QWORD *)&a1[1].params.magicNumber != 429065504i64 )
    {
LABEL_6:
      if ( a1->ExceptionCode != -2147483610 )
      {
LABEL_7:
        if ( (*(_BYTE *)a5 & 0x20) != 0 )
          return 1i64;
      }
    }
  }
  if ( (a1->ExceptionFlags & 0x66) != 0 )
  {
    if ( !*((_DWORD *)a5 + 2) )
      return 1i64;
    v13 = (_BYTE *)(*((int *)a5 + 2) + a4->ImageBase);
    if ( !(*(_DWORD *)&v13[-byte_14002FCD0[*v13 & 0xF] - 4] >> byte_14002FCD0[(*v13 & 0xF) + 16]) || a6 )
      return 1i64;
    if ( (a1->ExceptionFlags & 0x20) != 0 )
    {
      if ( a1->ExceptionCode == -2147483610 )
      {
        v14 = sub_14000C2D0((__int64)a5, (__int64)a4, a4->TargetIp);
        if ( v14 >= -1 )
        {
          if ( *((_DWORD *)a5 + 2) )
          {
            v15 = (_BYTE *)(*((int *)a5 + 2) + a4->ImageBase);
            v12 = *(_DWORD *)&v15[-byte_14002FCD0[*v15 & 0xF] - 4] >> byte_14002FCD0[(*v15 & 0xF) + 16];
          }
          if ( v14 < v12 )
          {
            pExceptionObject = a2;
LABEL_19:
            sub_14000EBD0(pExceptionObject, a4, a5);
            return 1i64;
          }
        }
        goto LABEL_35;
      }
      if ( a1->ExceptionCode == -2147483607 )
      {
        pThrowImageBase = (int)a1->params.pThrowImageBase;
        if ( pThrowImageBase >= -1 )
        {
          v18 = (_BYTE *)(*((int *)a5 + 2) + a4->ImageBase);
          if ( pThrowImageBase < *(_DWORD *)&v18[-byte_14002FCD0[*v18 & 0xF] - 4] >> byte_14002FCD0[(*v18 & 0xF) + 16] )
          {
            pExceptionObject = a1->params.pExceptionObject;
            goto LABEL_19;
          }
        }
LABEL_35:
        abort();
      }
    }
    __FrameHandler4::FrameUnwindToEmptyState(a2, a4, a5);
    return 1i64;
  }
  sub_14000E284(v25, a5, a4->ImageBase);
  if ( v25[0] || (*(_BYTE *)a5 & 0x40) != 0 )
  {
    if ( a1->ExceptionCode == -529697949 && a1->NumberParameters >= 3 && a1->params.magicNumber > 0x19930522 )
    {
      pForwardCompat = a1->params.pThrowInfo->pForwardCompat;
      if ( (_DWORD)pForwardCompat )
      {
        ThrowImageBase = GetThrowImageBase(v20, v19, v21);
        if ( pForwardCompat + ThrowImageBase )
          return ((__int64 (__fastcall *)(struct EHExceptionRecord *, unsigned __int64 *, __int64, struct _xDISPATCHER_CONTEXT *, struct FH4::FuncInfo4 *, int, __int64, _DWORD))(pForwardCompat + ThrowImageBase))(
                   a1,
                   a2,
                   a3,
                   a4,
                   a5,
                   a6,
                   a7,
                   (unsigned __int8)a8);
      }
    }
    FindHandler<__FrameHandler4>(a1, a5, a8, a6, a7);
  }
  return 1i64;
}


// --- Function: sub_14000E1AC ---
// attributes: thunk
__int64 __fastcall sub_14000E1AC(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct _s_FuncInfo *a5,
        int a6,
        __int64 a7,
        char a8)
{
  return sub_14000DCD4(a1, a2, a3, a4, a5, a6, a7, a8);
}


// --- Function: sub_14000E1B4 ---
__int64 __fastcall sub_14000E1B4(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        __int64 a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct FH4::FuncInfo4 *a5,
        int a6,
        __int64 a7,
        char a8)
{
  unsigned int v8; // ebx

  v8 = sub_14000DF04(a1, a2, a3, a4, a5, a6, a7, a8);
  *(_DWORD *)(sub_14000C014() + 120) = -2;
  return v8;
}


// --- Function: sub_14000E200 ---
FH4::HandlerMap4 *__fastcall sub_14000E200(FH4::HandlerMap4 *this, __int64 a2, __int64 a3, int a4)
{
  _BYTE *v5; // rdx
  __int64 v6; // rcx
  _BYTE *v7; // rdx

  *((_QWORD *)this + 1) = 0i64;
  *((_QWORD *)this + 2) = 0i64;
  *((_BYTE *)this + 24) = 0;
  *(_QWORD *)((char *)this + 28) = 0i64;
  *(_QWORD *)((char *)this + 36) = 0i64;
  *((_OWORD *)this + 3) = 0i64;
  *((_QWORD *)this + 8) = a3;
  *((_DWORD *)this + 18) = a4;
  if ( *(_DWORD *)(a2 + 12) )
  {
    v5 = (_BYTE *)(a3 + *(int *)(a2 + 12));
    *((_QWORD *)this + 1) = v5;
    v6 = *v5 & 0xF;
    v7 = &v5[-byte_14002FCD0[v6]];
    *(_DWORD *)this = *((_DWORD *)v7 - 1) >> byte_14002FCD0[v6 + 16];
    *((_QWORD *)this + 1) = v7;
    *((_QWORD *)this + 2) = v7;
    FH4::HandlerMap4::DecompHandler(this);
  }
  else
  {
    *(_DWORD *)this = 0;
  }
  return this;
}


// --- Function: sub_14000E284 ---
__int64 __fastcall sub_14000E284(__int64 a1, __int64 a2, __int64 a3)
{
  _BYTE *v4; // rdx
  __int64 v5; // rcx
  _BYTE *v6; // rdx
  int v7; // eax
  __int64 v8; // rcx
  _BYTE *v9; // rdx
  int v10; // eax
  __int64 v11; // rcx
  _BYTE *v12; // rdx
  int v13; // eax
  __int64 v14; // rcx
  _DWORD *v15; // rdx

  *(_QWORD *)(a1 + 8) = 0i64;
  *(_QWORD *)(a1 + 16) = 0i64;
  *(_OWORD *)(a1 + 24) = 0i64;
  if ( *(_DWORD *)(a2 + 12) )
  {
    v4 = (_BYTE *)(a3 + *(int *)(a2 + 12));
    *(_QWORD *)(a1 + 8) = v4;
    v5 = *v4 & 0xF;
    v6 = &v4[-byte_14002FCD0[v5]];
    v7 = *((_DWORD *)v6 - 1) >> byte_14002FCD0[v5 + 16];
    *(_QWORD *)(a1 + 8) = v6;
    *(_DWORD *)a1 = v7;
    *(_QWORD *)(a1 + 16) = v6;
    v8 = *v6 & 0xF;
    v9 = &v6[-byte_14002FCD0[v8]];
    v10 = *((_DWORD *)v9 - 1) >> byte_14002FCD0[v8 + 16];
    *(_QWORD *)(a1 + 8) = v9;
    *(_DWORD *)(a1 + 24) = v10;
    v11 = *v9 & 0xF;
    v12 = &v9[-byte_14002FCD0[v11]];
    v13 = *((_DWORD *)v12 - 1) >> byte_14002FCD0[v11 + 16];
    *(_QWORD *)(a1 + 8) = v12;
    *(_DWORD *)(a1 + 28) = v13;
    v14 = *v12 & 0xF;
    v15 = &v12[-byte_14002FCD0[v14]];
    *(_DWORD *)(a1 + 32) = *(v15 - 1) >> byte_14002FCD0[v14 + 16];
    *(_QWORD *)(a1 + 8) = v15;
    LODWORD(v14) = *v15;
    *(_QWORD *)(a1 + 8) = v15 + 1;
    *(_DWORD *)(a1 + 36) = v14;
  }
  else
  {
    *(_DWORD *)a1 = 0;
  }
  return a1;
}


// --- Function: sub_14000E368 ---
__int64 __fastcall sub_14000E368(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  sub_14000BA80((__int64 *)(a2 + 8), a1 + 8);
  *(_QWORD *)a1 = &std::bad_exception::`vftable';
  return a1;
}


// --- Function: sub_14000E3A4 ---
_QWORD *__fastcall sub_14000E3A4(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad exception";
  *a1 = &std::bad_exception::`vftable';
  return a1;
}


// --- Function: sub_14000E3C8 ---
__int64 __fastcall sub_14000E3C8(_QWORD *a1)
{
  __int64 v2; // r13
  __int64 v3; // rsi
  __int64 v4; // rbx
  _QWORD *v5; // r14
  __int64 v6; // rax
  __int64 FrameInfo; // r12
  __int64 v8; // rbx
  int v9; // eax
  __int64 v11; // [rsp+30h] [rbp-78h]
  __int64 v12; // [rsp+48h] [rbp-60h]
  char v13[72]; // [rsp+60h] [rbp-48h] BYREF
  __int64 v14; // [rsp+C0h] [rbp+18h]

  v2 = *(_QWORD *)(sub_14000C014() + 40);
  v14 = *(_QWORD *)(sub_14000C014() + 32);
  v3 = a1[10];
  v11 = a1[9];
  v4 = a1[8];
  v12 = a1[6];
  v5 = (_QWORD *)a1[5];
  _except_validate_context_record(v4);
  *(_QWORD *)(sub_14000C014() + 32) = v3;
  *(_QWORD *)(sub_14000C014() + 40) = v4;
  v6 = sub_14000C014();
  FrameInfo = CreateFrameInfo(v13, *(_QWORD *)(*(_QWORD *)(v6 + 32) + 40i64));
  if ( a1[11] )
    sub_14000C014();
  v8 = CallSettingFrame(v12, v5, 256i64);
  FindAndUnlinkFrame(FrameInfo);
  if ( *(_DWORD *)v3 == -529697949 && *(_DWORD *)(v3 + 24) == 4 )
  {
    v9 = *(_DWORD *)(v3 + 32);
    if ( v9 == 429065504 || (unsigned int)(v9 - 429065505) <= 1 )
    {
      if ( (unsigned int)IsExceptionObjectToBeDestroyed(*(_QWORD *)(v3 + 40)) )
        sub_14000BB50(v3);
    }
  }
  *(_QWORD *)(sub_14000C014() + 32) = v14;
  *(_QWORD *)(sub_14000C014() + 40) = v2;
  *(_QWORD *)(*(int *)(v11 + 28) + *v5) = -2i64;
  return v8;
}


// --- Function: sub_14000E5B4 ---
__int64 __fastcall sub_14000E5B4(__int64 a1)
{
  __int64 v2; // r13
  __int64 v3; // rsi
  __int64 v4; // rbx
  __int64 v5; // r14
  __int64 v6; // rax
  __int64 FrameInfo; // r12
  __int64 v8; // rax
  __int64 v9; // rbx
  int v10; // eax
  __int64 v12; // [rsp+30h] [rbp-88h]
  __int64 v13; // [rsp+50h] [rbp-68h]
  __int64 v14[2]; // [rsp+60h] [rbp-58h]
  char v15[72]; // [rsp+70h] [rbp-48h] BYREF
  int v16; // [rsp+C0h] [rbp+8h]

  v2 = *(_QWORD *)(sub_14000C014() + 40);
  v12 = *(_QWORD *)(sub_14000C014() + 32);
  v3 = *(_QWORD *)(a1 + 80);
  v4 = *(_QWORD *)(a1 + 64);
  v13 = *(_QWORD *)(a1 + 48);
  v5 = *(_QWORD *)(a1 + 40);
  v14[0] = *(_QWORD *)(a1 + 72);
  v14[1] = *(_QWORD *)(a1 + 104);
  v16 = *(_DWORD *)(a1 + 56);
  _except_validate_context_record(v4);
  *(_QWORD *)(sub_14000C014() + 32) = v3;
  *(_QWORD *)(sub_14000C014() + 40) = v4;
  v6 = sub_14000C014();
  FrameInfo = CreateFrameInfo(v15, *(_QWORD *)(*(_QWORD *)(v6 + 32) + 40i64));
  if ( *(_QWORD *)(a1 + 88) )
    sub_14000C014();
  v8 = CallSettingFrame_0(v13, v5, 256i64);
  v9 = v8;
  if ( v8 < 2 )
  {
    v9 = v14[v8];
    if ( !v9 )
      abort();
  }
  sub_14000F7D0(v9, v5);
  FindAndUnlinkFrame(FrameInfo);
  if ( *(_DWORD *)v3 == -529697949 && *(_DWORD *)(v3 + 24) == 4 )
  {
    v10 = *(_DWORD *)(v3 + 32);
    if ( v10 == 429065504 || (unsigned int)(v10 - 429065505) <= 1 )
    {
      if ( (unsigned int)IsExceptionObjectToBeDestroyed(*(_QWORD *)(v3 + 40)) )
        sub_14000BB50(v3);
    }
  }
  *(_QWORD *)(sub_14000C014() + 32) = v12;
  *(_QWORD *)(sub_14000C014() + 40) = v2;
  *(_DWORD *)(sub_14000C014() + 120) = v16;
  *(_DWORD *)(sub_14000C014() + 120) = -2;
  return v9;
}


// --- Function: sub_14000E97C ---
__int64 __fastcall sub_14000E97C(__int64 *a1, __int64 a2, _DWORD *a3)
{
  __int64 v3; // r9
  int v5; // eax
  int v6; // ecx
  __int64 result; // rax

  v3 = *a1;
  *a3 = 0;
  if ( *(_DWORD *)v3 != -529697949 )
    return 0i64;
  if ( *(_DWORD *)(v3 + 24) == 4 )
  {
    v5 = *(_DWORD *)(v3 + 32);
    if ( (v5 == 429065504 || (unsigned int)(v5 - 429065505) <= 1) && *(_QWORD *)(v3 + 40) == *(_QWORD *)(a2 + 40) )
      *a3 = 1;
  }
  if ( *(_DWORD *)v3 != -529697949 )
    return 0i64;
  if ( *(_DWORD *)(v3 + 24) != 4 )
    return 0i64;
  v6 = *(_DWORD *)(v3 + 32);
  if ( v6 != 429065504 && (unsigned int)(v6 - 429065505) > 1 )
    return 0i64;
  if ( *(_QWORD *)(v3 + 48) )
    return 0i64;
  *(_DWORD *)(sub_14000C014() + 64) = 1;
  result = 1i64;
  *a3 = 1;
  return result;
}


// --- Function: sub_14000EA44 ---
void __fastcall sub_14000EA44(unsigned __int64 *a1, _QWORD *a2, const struct _s_FuncInfo *a3, __int64 a4)
{
  int v4; // er12
  __int64 ImageBase; // r13
  int v9; // edi
  __int64 v10; // rax
  __int64 v11; // rdx
  __int64 v12; // rcx
  __int64 v13; // r8
  __int64 v14; // r9
  __int64 v15; // rax
  __int64 v16; // r14
  __int64 v17; // rcx
  __int64 dispUnwindMap; // rbx
  __int64 v19; // rdx
  __int64 v20; // r8
  __int64 v21; // r9
  __int64 v22; // rbx
  __int64 v23; // rbx
  __int64 v24; // rdx
  __int64 v25; // rcx
  __int64 v26; // r8
  __int64 v27; // r9
  __int64 v28; // rax
  __int64 v29; // rbx
  __int64 v30; // rdx
  __int64 v31; // rcx
  __int64 v32; // r8
  __int64 v33; // r9
  __int64 v34; // rdx
  __int64 v35; // rcx
  __int64 v36; // r8
  __int64 v37; // r9
  __int64 v38; // rbx
  __int64 v39; // rbx
  __int64 v40; // rdx
  __int64 v41; // rcx
  __int64 v42; // r8
  __int64 v43; // r9
  __int64 v44; // rax
  __int64 v45; // rax

  v4 = a4;
  ImageBase = GetImageBase(a1, a2, a3, a4);
  v9 = sub_14000C1BC(a1, a2, (__int64)a3);
  v10 = sub_14000C014();
  ++*(_DWORD *)(v10 + 48);
  while ( v9 != -1 && v9 > v4 )
  {
    if ( v9 <= -1 || v9 >= a3->maxState )
      abort();
    v15 = GetImageBase(v12, v11, v13, v14);
    v16 = 8i64 * v9;
    v17 = v16 + a3->dispUnwindMap;
    v9 = *(_DWORD *)(v17 + v15);
    dispUnwindMap = a3->dispUnwindMap;
    if ( *(_DWORD *)(v16 + GetImageBase(v17, v19, v20, v21) + dispUnwindMap + 4) )
    {
      v22 = a3->dispUnwindMap;
      v23 = *(int *)(v16 + GetImageBase(v12, v11, v13, v14) + v22 + 4);
      v28 = v23 + GetImageBase(v25, v24, v26, v27);
    }
    else
    {
      v28 = 0i64;
    }
    if ( v28 )
    {
      __FrameHandler3::SetState(a1, a3, v9);
      v29 = a3->dispUnwindMap;
      if ( *(_DWORD *)(v16 + GetImageBase(v31, v30, v32, v33) + v29 + 4) )
      {
        v38 = a3->dispUnwindMap;
        v39 = *(int *)(v16 + GetImageBase(v35, v34, v36, v37) + v38 + 4);
        v44 = v39 + GetImageBase(v41, v40, v42, v43);
      }
      else
      {
        v44 = 0i64;
      }
      CallSettingFrame(v44, a1, 259i64);
      SetImageBase(ImageBase);
    }
  }
  if ( *(int *)(sub_14000C014() + 48) > 0 )
  {
    v45 = sub_14000C014();
    --*(_DWORD *)(v45 + 48);
  }
  if ( v9 != -1 && v9 > v4 )
    abort();
  __FrameHandler3::SetState(a1, a3, v9);
}


// --- Function: sub_14000EBD0 ---
__int64 __fastcall sub_14000EBD0(_QWORD *a1, __int64 a2, __int64 a3, __int64 a4)
{
  int v4; // er13
  int v8; // edi
  _DWORD *v9; // r14
  __int64 v10; // rax
  _QWORD *v11; // rsi
  __int64 v12; // rcx
  FH4::UWMap4 *v13; // rdx
  _BYTE *v14; // rdx
  __int64 v15; // rcx
  FH4::UWMap4 *v16; // r15
  FH4::UWMap4 *v17; // rbx
  __m128i v18; // xmm6
  int v19; // er9
  int v20; // eax
  int v21; // ecx
  __int64 v22; // rdx
  __m128i v23; // xmm6
  __int64 v24; // r8
  __int64 result; // rax
  FH4::UWMap4 *v26[2]; // [rsp+30h] [rbp-108h] BYREF
  int v27; // [rsp+40h] [rbp-F8h]
  int v28; // [rsp+44h] [rbp-F4h]
  int v29; // [rsp+48h] [rbp-F0h]
  int *v30; // [rsp+50h] [rbp-E8h] BYREF
  FH4::UWMap4 *v31; // [rsp+58h] [rbp-E0h]
  __int64 *v32; // [rsp+60h] [rbp-D8h]
  __int64 ImageBase; // [rsp+68h] [rbp-D0h]
  __int64 v34; // [rsp+70h] [rbp-C8h]
  _QWORD *v35; // [rsp+78h] [rbp-C0h]
  _QWORD *v36; // [rsp+80h] [rbp-B8h]
  int *v37; // [rsp+88h] [rbp-B0h]
  FH4::UWMap4 *v38; // [rsp+90h] [rbp-A8h]
  __int128 v39; // [rsp+A0h] [rbp-98h] BYREF
  __m128i v40; // [rsp+B0h] [rbp-88h]
  int v41; // [rsp+C0h] [rbp-78h] BYREF
  FH4::UWMap4 *v42; // [rsp+C8h] [rbp-70h]
  __int128 v43; // [rsp+D0h] [rbp-68h]

  v4 = a4;
  v35 = a1;
  v32 = a1;
  v29 = a4;
  ImageBase = GetImageBase(a1, a2, a3, a4);
  v8 = sub_14000C260(a3, (_QWORD *)a2);
  v9 = (_DWORD *)(a2 + 72);
  v34 = a2 + 72;
  if ( *(_DWORD *)(a2 + 72) )
  {
    if ( *(_DWORD *)(sub_14000C014() + 120) != -2 )
      abort();
    v8 = *v9 - 2;
  }
  else if ( *(_DWORD *)(sub_14000C014() + 120) != -2 )
  {
    v8 = *(_DWORD *)(sub_14000C014() + 120);
    *(_DWORD *)(sub_14000C014() + 120) = -2;
  }
  v10 = sub_14000C014();
  ++*(_DWORD *)(v10 + 48);
  v11 = (_QWORD *)(a2 + 8);
  v36 = v11;
  v12 = *v11;
  v13 = 0i64;
  v42 = 0i64;
  v43 = 0i64;
  if ( *(_DWORD *)(a3 + 8) )
  {
    v14 = (_BYTE *)(v12 + *(int *)(a3 + 8));
    v15 = *v14 & 0xF;
    v13 = (FH4::UWMap4 *)&v14[-byte_14002FCD0[v15]];
    v41 = *((_DWORD *)v13 - 1) >> byte_14002FCD0[v15 + 16];
    v42 = v13;
  }
  else
  {
    v41 = 0;
  }
  v26[0] = (FH4::UWMap4 *)&v41;
  v26[1] = v13;
  v30 = &v41;
  v31 = v13;
  FH4::UWMap4::getStartStop(
    (FH4::UWMap4 *)&v41,
    v8,
    v4,
    (struct FH4::UWMap4::iterator *)v26,
    (struct FH4::UWMap4::iterator *)&v30);
  while ( 1 )
  {
    v37 = &v41;
    v38 = v42;
    v16 = v26[1];
    if ( v26[1] < v42 || v26[1] <= v31 )
      break;
    FH4::UWMap4::ReadEntry(v26[0], (unsigned __int8 **)&v26[1]);
    v26[1] = v16;
    v17 = v26[0];
    v40 = *((__m128i *)v26[0] + 1);
    v18 = v40;
    v39 = *(_OWORD *)v26;
    FH4::UWMap4::ReadEntry(v26[0], (unsigned __int8 **)&v26[1]);
    v26[1] = (FH4::UWMap4 *)((char *)v16 - *((unsigned int *)v17 + 4));
    v8 = sub_14000F270((unsigned int)&v30, v4, (unsigned int)&v39, v8, (__int64)v26);
    v28 = v8;
    v27 = 0;
    v19 = 0;
    v20 = _mm_cvtsi128_si32(_mm_srli_si128(v18, 8));
    v21 = _mm_cvtsi128_si32(_mm_srli_si128(v18, 4));
    if ( v21 )
      v19 = v20;
    v27 = v19;
    if ( v19 )
    {
      *v9 = v8 + 2;
      if ( (unsigned int)(v21 - 1) <= 1 )
      {
        v22 = *v32;
        v23 = _mm_srli_si128(v18, 12);
        if ( v21 == 2 )
          v24 = *(_QWORD *)((unsigned int)_mm_cvtsi128_si32(v23) + v22);
        else
          v24 = v22 + (unsigned int)_mm_cvtsi128_si32(v23);
        sub_14000F800(*v11 + v19, v22, v24, 259i64);
      }
      else
      {
        CallSettingFrame(*v11 + v19, a1, 259i64);
      }
      SetImageBase(ImageBase);
    }
  }
  result = sub_14000C014();
  if ( *(int *)(result + 48) > 0 )
  {
    result = sub_14000C014();
    --*(_DWORD *)(result + 48);
  }
  return result;
}


// --- Function: sub_14000EF74 ---
char __fastcall sub_14000EF74(__int64 a1, _DWORD *a2, __int64 a3)
{
  __int64 v4; // rsi
  char v5; // r12
  int i; // ebp
  __int64 v7; // rdi
  int *v8; // rdi
  __int64 v9; // rbx
  __int64 v10; // rdx
  __int64 v11; // rcx
  __int64 v12; // r8
  int v13; // er15
  __int64 v14; // rsi
  __int64 ThrowImageBase; // rax
  __int64 v16; // rbx
  __int64 v17; // rsi
  _BYTE *v18; // rdi
  __int64 v19; // rdx
  __int64 v20; // rcx
  __int64 v21; // r8
  __int64 v22; // r9
  __int64 ImageBase; // rax
  __int64 v24; // r9
  int *v27; // [rsp+68h] [rbp+10h]

  v4 = a1;
  if ( !a2 )
    abort();
  v5 = 0;
  for ( i = 0; i < *a2; ++i )
  {
    v7 = *(int *)(*(_QWORD *)(v4 + 48) + 12i64);
    v8 = (int *)(GetThrowImageBase(a1, a2, a3) + 4 + v7);
    v27 = v8;
    v9 = *(int *)(*(_QWORD *)(v4 + 48) + 12i64);
    v13 = *(_DWORD *)(GetThrowImageBase(v11, v10, v12) + v9);
    if ( v13 > 0 )
    {
      while ( 1 )
      {
        v14 = *v8;
        ThrowImageBase = GetThrowImageBase(a1, a2, a3);
        v16 = (int)a2[1];
        v17 = ThrowImageBase + v14;
        v18 = *(_BYTE **)(a1 + 48);
        ImageBase = GetImageBase(v20, v19, v21, v22);
        if ( (unsigned int)sub_14000DA74(v16 + ImageBase + 20i64 * i, v17, v18, v24) )
          break;
        --v13;
        v8 = ++v27;
        if ( v13 <= 0 )
          goto LABEL_8;
      }
      v5 = 1;
LABEL_8:
      v4 = a1;
    }
  }
  return v5;
}


// --- Function: sub_14000F05C ---
char __fastcall sub_14000F05C(int *a1, __int64 a2, __int64 a3, __int64 a4)
{
  int v4; // ebp
  __int64 i; // rsi
  __int64 v7; // rbx
  __int64 v8; // rdx
  __int64 v9; // rcx
  __int64 v10; // r8
  __int64 v11; // r9
  __int64 v12; // rbx
  __int64 v13; // rbx
  __int64 v14; // rdx
  __int64 v15; // rcx
  __int64 v16; // r8
  __int64 v17; // r9
  __int64 v18; // rax

  v4 = 0;
  if ( *a1 <= 0 )
    return 0;
  for ( i = 0i64; ; i += 20i64 )
  {
    v7 = a1[1];
    if ( *(_DWORD *)(i + GetImageBase(a1, a2, a3, a4) + v7 + 4) )
    {
      v12 = a1[1];
      v13 = *(int *)(i + GetImageBase(v9, v8, v10, v11) + v12 + 4);
      v18 = v13 + GetImageBase(v15, v14, v16, v17);
    }
    else
    {
      v18 = 0i64;
    }
    if ( !sub_14000BFDC(v18 + 8, (__int64)&qword_140040280) )
      break;
    if ( ++v4 >= *a1 )
      return 0;
  }
  return 1;
}


// --- Function: sub_14000F270 ---
__int64 __fastcall sub_14000F270(__int64 a1, unsigned int a2, __int64 a3, unsigned int a4, __int64 a5)
{
  unsigned __int64 v7; // rdx
  FH4::UWMap4 *v9[2]; // [rsp+20h] [rbp-18h] BYREF

  v7 = *(_QWORD *)(a5 + 8);
  if ( v7 > *(_QWORD *)(a3 + 8) || *(_QWORD *)(a1 + 8) > v7 )
    return 0xFFFFFFFFi64;
  if ( (__int64)(v7 - *(_QWORD *)(a1 + 8)) >= (__int64)(*(_QWORD *)(a3 + 8) - v7) )
  {
    a2 = a4;
    *(_OWORD *)v9 = *(_OWORD *)a5;
    if ( *(_QWORD *)(a3 + 8) > v7 )
    {
      do
      {
        FH4::UWMap4::ReadEntry(v9[0], (unsigned __int8 **)&v9[1]);
        --a2;
      }
      while ( (FH4::UWMap4 *)*(_QWORD *)(a3 + 8) > v9[1] );
    }
  }
  else
  {
    *(_OWORD *)v9 = *(_OWORD *)a1;
    if ( v7 > *(_QWORD *)(a1 + 8) )
    {
      do
      {
        FH4::UWMap4::ReadEntry(v9[0], (unsigned __int8 **)&v9[1]);
        ++a2;
      }
      while ( (FH4::UWMap4 *)*(_QWORD *)(a5 + 8) > v9[1] );
    }
  }
  return a2;
}


// --- Function: sub_14000F350 ---
void sub_14000F350()
{
  ;
}


// --- Function: nullsub_1 ---
void nullsub_1()
{
  ;
}


// --- Function: sub_14000F43C ---
FARPROC __fastcall sub_14000F43C(unsigned int a1, const CHAR *a2, unsigned int *a3, unsigned int *a4)
{
  __int64 v4; // rdi
  unsigned int *v6; // rbp
  FARPROC result; // rax
  __int64 v9; // rsi
  HMODULE Library; // rbx
  const WCHAR *v11; // r15

  v4 = a1;
  v6 = a3;
  result = (FARPROC)qword_140041380[a1];
  if ( result == (FARPROC)-1i64 )
    return 0i64;
  if ( !result )
  {
    if ( a3 == a4 )
      goto LABEL_13;
    while ( 1 )
    {
      v9 = *v6;
      Library = (HMODULE)qword_140041368[v9];
      if ( Library )
      {
        if ( Library != (HMODULE)-1i64 )
          goto LABEL_18;
      }
      else
      {
        v11 = off_140030C30[v9];
        Library = LoadLibraryExW(v11, 0i64, 0x800u);
        if ( Library
          || GetLastError() == 87
          && (unsigned int)sub_140018CD0(v11, L"api-ms-", 7i64)
          && (Library = LoadLibraryExW(v11, 0i64, 0)) != 0i64 )
        {
          if ( _InterlockedExchange64(&qword_140041368[v9], (__int64)Library) )
            FreeLibrary(Library);
LABEL_18:
          result = GetProcAddress(Library, a2);
          if ( result )
          {
            _InterlockedExchange64(&qword_140041380[v4], (__int64)result);
            return result;
          }
LABEL_13:
          _InterlockedExchange64(&qword_140041380[v4], -1i64);
          return 0i64;
        }
        _InterlockedExchange64(&qword_140041368[v9], -1i64);
      }
      if ( ++v6 == a4 )
        goto LABEL_13;
    }
  }
  return result;
}


// --- Function: sub_14000F800 ---
void __fastcall sub_14000F800(__int64 a1, __int64 a2, __int64 a3)
{
  void (__fastcall *v3)(__int64); // rax

  sub_14000F350();
  v3(a3);
  nullsub_1();
  sub_14000F350();
}


// --- Function: j__calloc_base ---
// attributes: thunk
void *__cdecl j__calloc_base(size_t Count, size_t Size)
{
  return calloc_base(Count, Size);
}


// --- Function: sub_14000F858 ---
__int64 sub_14000F858()
{
  int v0; // eax
  __int64 v1; // rbx
  __int64 v2; // rdi
  __int64 v4; // rbp
  _DWORD *v5; // rsi
  char *v6; // r14

  v0 = dword_1400413A8;
  v1 = 0i64;
  v2 = 3i64;
  if ( !dword_1400413A8 )
  {
    v0 = 512;
LABEL_5:
    dword_1400413A8 = v0;
    goto LABEL_6;
  }
  if ( dword_1400413A8 < 3 )
  {
    v0 = 3;
    goto LABEL_5;
  }
LABEL_6:
  qword_1400413B0 = calloc_base(v0, 8ui64);
  sub_140018D90(0i64);
  if ( !qword_1400413B0 )
  {
    dword_1400413A8 = 3;
    qword_1400413B0 = calloc_base(3ui64, 8ui64);
    sub_140018D90(0i64);
    if ( !qword_1400413B0 )
      return 0xFFFFFFFFi64;
  }
  v4 = 0i64;
  v5 = &unk_14003F0E8;
  v6 = (char *)&unk_14003F0D0;
  do
  {
    InitializeCriticalSectionEx((LPCRITICAL_SECTION)(v6 + 48), 0xFA0u, 0);
    *(_QWORD *)((char *)qword_1400413B0 + v1) = v6;
    if ( *(_QWORD *)(qword_1400418D0[v4 >> 6] + 72 * (v4 & 0x3F) + 40) >= 0xFFFFFFFFFFFFFFFEui64
      || *(_QWORD *)(qword_1400418D0[v4 >> 6] + 72 * (v4 & 0x3F) + 40) == 0i64 )
    {
      *v5 = -2;
    }
    ++v4;
    v6 += 88;
    v1 += 8i64;
    v5 += 22;
    --v2;
  }
  while ( v2 );
  return 0i64;
}


// --- Function: sub_14000FA48 ---
__int64 __fastcall sub_14000FA48(__int64 a1)
{
  DWORD LastError; // eax
  bool v3; // zf
  __int64 v4; // rdx
  __int64 v5; // rax
  DWORD v6; // ecx
  __int64 v7; // rbx
  DWORD dwErrCode; // [rsp+30h] [rbp+8h] BYREF

  if ( !*(_QWORD *)a1 )
  {
    LastError = GetLastError();
    v3 = *(_BYTE *)(a1 + 16) == 0;
    dwErrCode = LastError;
    if ( v3 )
    {
      *(_QWORD *)(a1 + 8) = 0i64;
      v4 = 0i64;
      *(_BYTE *)(a1 + 16) = 1;
    }
    else
    {
      v4 = *(_QWORD *)(a1 + 8);
    }
    v5 = sub_14001A0E4(&dwErrCode, v4);
    v6 = dwErrCode;
    v7 = v5;
    *(_QWORD *)a1 = v5;
    SetLastError(v6);
    if ( !v7 )
      abort();
  }
  return *(_QWORD *)a1;
}


// --- Function: sub_14000FAB0 ---
__int64 __fastcall sub_14000FAB0(__int64 a1)
{
  __int64 v1; // rsi
  __int64 v2; // rdi
  __int64 v4; // rax
  DWORD v5; // ecx
  DWORD dwErrCode; // [rsp+30h] [rbp+8h] BYREF

  v1 = *(_QWORD *)a1;
  v2 = 0i64;
  if ( !*(_QWORD *)a1 )
  {
    dwErrCode = GetLastError();
    if ( *(_BYTE *)(a1 + 16) )
    {
      v2 = *(_QWORD *)(a1 + 8);
    }
    else
    {
      *(_QWORD *)(a1 + 8) = 0i64;
      *(_BYTE *)(a1 + 16) = 1;
    }
    v4 = sub_14001A0E4(&dwErrCode, v2);
    v5 = dwErrCode;
    v1 = v4;
    *(_QWORD *)a1 = v4;
    SetLastError(v5);
  }
  return v1;
}


// --- Function: sub_14000FB1C ---
__int64 __fastcall sub_14000FB1C(__int64 a1, __int64 a2)
{
  __int64 v2; // rbx
  DWORD LastError; // eax

  v2 = 0i64;
  if ( *(_BYTE *)(a2 + 16) )
  {
    v2 = *(_QWORD *)(a2 + 8);
  }
  else
  {
    LastError = GetLastError();
    *(_QWORD *)(a2 + 8) = 0i64;
    *(_BYTE *)(a2 + 16) = 1;
    SetLastError(LastError);
  }
  return a1 + 8 * v2;
}


// --- Function: sub_14000FB68 ---
void __fastcall sub_14000FB68(int a1, int a2, int a3)
{
  DWORD64 Rip; // r14
  struct _IMAGE_RUNTIME_FUNCTION_ENTRY *v7; // rax
  BOOL v8; // edi
  unsigned __int64 ImageBase; // [rsp+40h] [rbp-C0h] BYREF
  unsigned __int64 EstablisherFrame; // [rsp+48h] [rbp-B8h] BYREF
  PVOID HandlerData; // [rsp+50h] [rbp-B0h] BYREF
  struct _EXCEPTION_POINTERS ExceptionInfo; // [rsp+58h] [rbp-A8h] BYREF
  int v13[4]; // [rsp+70h] [rbp-90h] BYREF
  DWORD64 v14; // [rsp+80h] [rbp-80h]
  _CONTEXT ContextRecord; // [rsp+110h] [rbp+10h] BYREF
  DWORD64 retaddr; // [rsp+608h] [rbp+508h]
  __int64 v17; // [rsp+610h] [rbp+510h] BYREF

  if ( a1 != -1 )
    sub_14000A9BC();
  sub_140029E10(v13, 0i64, 152i64);
  sub_140029E10(&ContextRecord, 0i64, 1232i64);
  EstablisherFrame = 0i64;
  ImageBase = 0i64;
  HandlerData = 0i64;
  ExceptionInfo.ExceptionRecord = (PEXCEPTION_RECORD)v13;
  ExceptionInfo.ContextRecord = &ContextRecord;
  RtlCaptureContext(&ContextRecord);
  Rip = ContextRecord.Rip;
  v7 = RtlLookupFunctionEntry(ContextRecord.Rip, &ImageBase, 0i64);
  if ( v7 )
    RtlVirtualUnwind(0, ImageBase, Rip, v7, &ContextRecord, &HandlerData, &EstablisherFrame, 0i64);
  ContextRecord.Rip = retaddr;
  v13[0] = a2;
  ContextRecord.Rsp = (DWORD64)&v17;
  v14 = retaddr;
  v13[1] = a3;
  v8 = IsDebuggerPresent();
  SetUnhandledExceptionFilter(0i64);
  if ( !UnhandledExceptionFilter(&ExceptionInfo) && !v8 && a1 != -1 )
    sub_14000A9BC();
}


// --- Function: sub_14000FCD8 ---
void __fastcall sub_14000FCD8(__int64 a1)
{
  qword_1400413C0 = a1;
}


// --- Function: sub_14000FCE0 ---
__int64 __fastcall sub_14000FCE0(wchar_t *a1, wchar_t *a2, wchar_t *a3, unsigned int a4, uintptr_t a5)
{
  __int64 result; // rax
  int v6; // ebx
  int v7; // ebx
  __int64 v8[2]; // [rsp+30h] [rbp-40h] BYREF
  char v9; // [rsp+40h] [rbp-30h]
  __int128 v10; // [rsp+48h] [rbp-28h]
  char v11; // [rsp+58h] [rbp-18h]
  int v12; // [rsp+5Ch] [rbp-14h]
  char v13; // [rsp+60h] [rbp-10h]
  int v14; // [rsp+64h] [rbp-Ch]
  char v15; // [rsp+68h] [rbp-8h]

  v8[0] = 0i64;
  v9 = 0;
  v11 = 0;
  v13 = 0;
  v15 = 0;
  if ( !dword_1400417F8 )
  {
    v11 = 1;
    v10 = *(_OWORD *)&off_14003F458;
  }
  result = sub_14000FD7C(a1, a2, a3, a4, a5, (__int64)v8);
  if ( v11 == 2 )
  {
    result = v8[0];
    *(_DWORD *)(v8[0] + 936) &= ~2u;
  }
  if ( v13 )
  {
    v6 = v12;
    result = sub_14000FA48((__int64)v8);
    *(_DWORD *)(result + 32) = v6;
  }
  if ( v15 )
  {
    v7 = v14;
    result = sub_14000FA48((__int64)v8);
    *(_DWORD *)(result + 36) = v7;
  }
  return result;
}


// --- Function: sub_14000FD7C ---
__int64 __fastcall sub_14000FD7C(
        wchar_t *Expression,
        wchar_t *FunctionName,
        wchar_t *FileName,
        unsigned int LineNo,
        uintptr_t Reserved,
        __int64 a6)
{
  __int64 v10; // rax
  __int64 (__fastcall *v11)(wchar_t *, wchar_t *, wchar_t *, _QWORD, uintptr_t); // rax
  __int64 (__fastcall *v13)(wchar_t *, wchar_t *, wchar_t *, _QWORD, uintptr_t); // r10

  v10 = sub_14000FAB0(a6);
  if ( v10 )
  {
    v11 = *(__int64 (__fastcall **)(wchar_t *, wchar_t *, wchar_t *, _QWORD, uintptr_t))(v10 + 952);
    if ( v11 )
      return v11(Expression, FunctionName, FileName, LineNo, Reserved);
  }
  v13 = (__int64 (__fastcall *)(wchar_t *, wchar_t *, wchar_t *, _QWORD, uintptr_t))__ROR8__(
                                                                                      _security_cookie ^ *(_QWORD *)sub_14000FB1C((__int64)&qword_1400413C0, a6),
                                                                                      _security_cookie & 0x3F);
  if ( !v13 )
    invoke_watson(Expression, FunctionName, FileName, LineNo, Reserved);
  return v13(Expression, FunctionName, FileName, LineNo, Reserved);
}


// --- Function: sub_14000FEDC ---
char __fastcall sub_14000FEDC(__int64 a1, unsigned __int64 a2, __int64 a3)
{
  char result; // al
  char v5; // di
  unsigned __int64 v6; // rsi
  void *v7; // rbx

  if ( a2 <= 0x7FFFFFFFFFFFFFFFi64 )
  {
    v5 = 0;
    v6 = 2 * a2;
    if ( (*(_QWORD *)(a1 + 1032) || v6 > 0x400) && v6 > *(_QWORD *)(a1 + 1024) )
    {
      v7 = malloc_base(2 * a2);
      if ( v7 )
      {
        sub_140018D90(*(LPVOID *)(a1 + 1032));
        *(_QWORD *)(a1 + 1032) = v7;
        v5 = 1;
        *(_QWORD *)(a1 + 1024) = v6;
      }
      sub_140018D90(0i64);
      return v5;
    }
    else
    {
      return 1;
    }
  }
  else
  {
    *(_BYTE *)(a3 + 48) = 1;
    result = 0;
    *(_DWORD *)(a3 + 44) = 12;
  }
  return result;
}


// --- Function: sub_14000FF84 ---
__int64 __fastcall sub_14000FF84(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  char *v4; // r12
  unsigned int v5; // ebp
  _QWORD *v8; // rcx
  char v9; // si
  char *v10; // rcx
  unsigned int v11; // er14
  int v12; // edi
  int v13; // eax
  char v14; // dl
  int v15; // eax
  int v16; // eax
  char *v17; // r8
  __int64 v18; // rdx
  __int64 v19; // r9
  __int64 v20; // rcx
  BOOL v21; // ecx
  bool v22; // cf
  bool v23; // zf
  char **v24; // rax
  int v26; // eax
  int v27; // ecx
  _QWORD *v28; // rdx
  _QWORD *v29; // rax

  v4 = *(char **)a2;
  v5 = a3;
  if ( !*(_QWORD *)a2 )
  {
    *(_DWORD *)sub_140012138(a1, a2, a3, a4) = 22;
    invalid_parameter_noinfo();
    goto LABEL_6;
  }
  if ( (_DWORD)a3 && (unsigned int)(a3 - 2) > 0x22 )
  {
    *(_BYTE *)(a1 + 48) = 1;
    *(_DWORD *)(a1 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a1);
LABEL_6:
    v8 = *(_QWORD **)(a2 + 8);
    if ( v8 )
      *v8 = *(_QWORD *)a2;
    return 0i64;
  }
  v9 = *v4;
  v10 = v4 + 1;
  v11 = 0;
  *(_QWORD *)a2 = v4 + 1;
  v12 = (unsigned __int8)a4 | 2;
  if ( v9 != 45 )
    v12 = (unsigned __int8)a4;
  if ( v9 == 45 || v9 == 43 )
  {
    v9 = *v10;
    v10 = v4 + 2;
    *(_QWORD *)a2 = v4 + 2;
  }
  if ( (a3 & 0xFFFFFFEF) == 0 )
  {
    if ( (unsigned __int8)(v9 - 48) > 9u )
    {
      if ( (unsigned __int8)(v9 - 97) > 0x19u )
      {
        if ( (unsigned __int8)(v9 - 65) > 0x19u )
          goto LABEL_28;
        v13 = v9 - 55;
      }
      else
      {
        v13 = v9 - 87;
      }
    }
    else
    {
      v13 = v9 - 48;
    }
    if ( !v13 )
    {
      v14 = *v10;
      *(_QWORD *)a2 = v10 + 1;
      if ( ((v14 - 88) & 0xDF) != 0 )
      {
        *(_QWORD *)a2 = v10;
        v15 = 8;
        if ( (_DWORD)a3 )
          v15 = a3;
        v5 = v15;
        if ( v14 && *v10 != v14 )
        {
          *(_DWORD *)((__int64 (*)(void))sub_140012138)() = 22;
          invalid_parameter_noinfo();
        }
        goto LABEL_32;
      }
      v9 = v10[1];
      *(_QWORD *)a2 = v10 + 2;
      v16 = 16;
      goto LABEL_29;
    }
LABEL_28:
    v16 = 10;
LABEL_29:
    if ( (_DWORD)a3 )
      v16 = a3;
    v5 = v16;
  }
LABEL_32:
  v17 = *(char **)a2;
  v18 = 0xFFFFFFFF % v5;
  v19 = 0xFFFFFFFF / v5;
  while ( 1 )
  {
    if ( (unsigned __int8)(v9 - 48) > 9u )
    {
      if ( (unsigned __int8)(v9 - 97) > 0x19u )
        v20 = (unsigned __int8)(v9 - 65) > 0x19u ? 0xFFFFFFFFi64 : (unsigned int)(v9 - 55);
      else
        v20 = (unsigned int)(v9 - 87);
    }
    else
    {
      v20 = (unsigned int)(v9 - 48);
    }
    if ( (unsigned int)v20 >= v5 )
      break;
    v9 = *v17;
    v18 = v5 * v11 + (unsigned int)v20;
    v21 = (unsigned int)v18 < v5 * v11;
    v22 = v11 < (unsigned int)v19;
    v23 = v11 == (_DWORD)v19;
    v11 = v18;
    v12 |= (4 * (!v22 && !v23 || v21)) | 8;
    *(_QWORD *)a2 = ++v17;
  }
  *(_QWORD *)a2 = v17 - 1;
  if ( v9 && *(v17 - 1) != v9 )
  {
    *(_DWORD *)sub_140012138(v20, v18, v17, v19) = 22;
    invalid_parameter_noinfo();
  }
  if ( (v12 & 8) == 0 )
  {
    v24 = *(char ***)(a2 + 8);
    *(_QWORD *)a2 = v4;
    if ( v24 )
      *v24 = v4;
    return 0i64;
  }
  if ( (v12 & 4) != 0 )
  {
    v26 = 1;
    v27 = v12;
    goto LABEL_57;
  }
  if ( (v12 & 1) == 0 )
  {
    if ( (v12 & 2) == 0 )
      goto LABEL_68;
    goto LABEL_67;
  }
  if ( (v12 & 2) == 0 )
  {
    if ( v11 <= 0x7FFFFFFF )
    {
LABEL_68:
      v29 = *(_QWORD **)(a2 + 8);
      if ( v29 )
        *v29 = *(_QWORD *)a2;
      return v11;
    }
    goto LABEL_56;
  }
  if ( v11 <= 0x80000000 )
  {
LABEL_67:
    v11 = -v11;
    goto LABEL_68;
  }
LABEL_56:
  v27 = 1;
  v26 = v12;
LABEL_57:
  *(_BYTE *)(a1 + 48) = 1;
  *(_DWORD *)(a1 + 44) = 34;
  if ( (v27 & v26) == 0 )
  {
    v11 = -1;
    goto LABEL_68;
  }
  v28 = *(_QWORD **)(a2 + 8);
  if ( (v12 & 2) != 0 )
  {
    if ( v28 )
      *v28 = *(_QWORD *)a2;
    return 0x80000000i64;
  }
  else
  {
    if ( v28 )
      *v28 = *(_QWORD *)a2;
    return 0x7FFFFFFFi64;
  }
}


// --- Function: sub_140010238 ---
char __fastcall sub_140010238(__int64 a1, char a2)
{
  __int64 v2; // r8
  int v5; // edx
  __int64 v6; // rdi
  __int64 *v7; // rcx
  __int64 v8; // rsi
  unsigned __int16 *v9; // rcx
  unsigned __int8 *v10; // rcx
  __int64 v11; // rax
  unsigned int *v13; // rcx
  __int64 v14; // r8

  v2 = *(unsigned int *)(a1 + 52);
  if ( (int)v2 > 5 )
  {
    v2 = (unsigned int)(v2 - 6);
    if ( (_DWORD)v2 )
    {
      v2 = (unsigned int)(v2 - 1);
      if ( (_DWORD)v2 )
      {
        v2 = (unsigned int)(v2 - 2);
        if ( (_DWORD)v2 )
          goto LABEL_6;
      }
    }
  }
  else if ( (_DWORD)v2 != 5 )
  {
    if ( !(_DWORD)v2 )
      goto LABEL_25;
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 1i64;
      v10 = *(unsigned __int8 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v10 + 8;
      if ( (v5 & 0x10) != 0 )
        v8 = (char)*v10;
      else
        v8 = *v10;
      goto LABEL_9;
    }
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 2i64;
      v9 = *(unsigned __int16 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v9 + 4;
      if ( (v5 & 0x10) != 0 )
        v8 = (__int16)*v9;
      else
        v8 = *v9;
      goto LABEL_9;
    }
LABEL_6:
    v2 = (unsigned int)(v2 - 1);
    if ( (_DWORD)v2 )
    {
      if ( (_DWORD)v2 != 1 )
      {
        v11 = *(_QWORD *)(a1 + 8);
        *(_BYTE *)(v11 + 48) = 1;
        *(_DWORD *)(v11 + 44) = 22;
        sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
        return 0;
      }
      goto LABEL_8;
    }
LABEL_25:
    v5 = *(_DWORD *)(a1 + 40);
    v6 = 4i64;
    v13 = *(unsigned int **)(a1 + 24);
    *(_QWORD *)(a1 + 24) = v13 + 2;
    if ( (v5 & 0x10) != 0 )
      v8 = (int)*v13;
    else
      v8 = *v13;
    goto LABEL_9;
  }
LABEL_8:
  v5 = *(_DWORD *)(a1 + 40);
  v6 = 8i64;
  v7 = *(__int64 **)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v7 + 1;
  v8 = *v7;
LABEL_9:
  if ( (v5 & 0x10) != 0 && v8 < 0 )
  {
    v8 = -v8;
    v5 |= 0x40u;
    *(_DWORD *)(a1 + 40) = v5;
  }
  if ( *(int *)(a1 + 48) >= 0 )
  {
    v14 = *(_QWORD *)(a1 + 8);
    *(_DWORD *)(a1 + 40) = v5 & 0xFFFFFFF7;
    sub_14000FEDC(a1 + 80, *(int *)(a1 + 48), v14);
  }
  else
  {
    *(_DWORD *)(a1 + 48) = 1;
  }
  if ( !v8 )
    *(_DWORD *)(a1 + 40) &= ~0x20u;
  *(_BYTE *)(a1 + 76) = 0;
  LOBYTE(v2) = a2;
  if ( v6 == 8 )
    sub_1400109E4(a1, v8, v2);
  else
    sub_140010844(a1, (unsigned int)v8, v2);
  if ( (*(_DWORD *)(a1 + 40) & 0x80) != 0 && (!*(_DWORD *)(a1 + 72) || **(_BYTE **)(a1 + 64) != 48) )
  {
    *(_BYTE *)--*(_QWORD *)(a1 + 64) = 48;
    ++*(_DWORD *)(a1 + 72);
  }
  return 1;
}


// --- Function: sub_14001043C ---
char __fastcall sub_14001043C(__int64 a1, char a2)
{
  __int64 v2; // r8
  int v5; // edx
  __int64 v6; // rdi
  __int64 *v7; // rcx
  __int64 v8; // rsi
  unsigned __int16 *v9; // rcx
  unsigned __int8 *v10; // rcx
  __int64 v11; // rax
  unsigned int *v13; // rcx
  __int64 v14; // r8

  v2 = *(unsigned int *)(a1 + 52);
  if ( (int)v2 > 5 )
  {
    v2 = (unsigned int)(v2 - 6);
    if ( (_DWORD)v2 )
    {
      v2 = (unsigned int)(v2 - 1);
      if ( (_DWORD)v2 )
      {
        v2 = (unsigned int)(v2 - 2);
        if ( (_DWORD)v2 )
          goto LABEL_6;
      }
    }
  }
  else if ( (_DWORD)v2 != 5 )
  {
    if ( !(_DWORD)v2 )
      goto LABEL_25;
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 1i64;
      v10 = *(unsigned __int8 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v10 + 8;
      if ( (v5 & 0x10) != 0 )
        v8 = (char)*v10;
      else
        v8 = *v10;
      goto LABEL_9;
    }
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 2i64;
      v9 = *(unsigned __int16 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v9 + 4;
      if ( (v5 & 0x10) != 0 )
        v8 = (__int16)*v9;
      else
        v8 = *v9;
      goto LABEL_9;
    }
LABEL_6:
    v2 = (unsigned int)(v2 - 1);
    if ( (_DWORD)v2 )
    {
      if ( (_DWORD)v2 != 1 )
      {
        v11 = *(_QWORD *)(a1 + 8);
        *(_BYTE *)(v11 + 48) = 1;
        *(_DWORD *)(v11 + 44) = 22;
        sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
        return 0;
      }
      goto LABEL_8;
    }
LABEL_25:
    v5 = *(_DWORD *)(a1 + 40);
    v6 = 4i64;
    v13 = *(unsigned int **)(a1 + 24);
    *(_QWORD *)(a1 + 24) = v13 + 2;
    if ( (v5 & 0x10) != 0 )
      v8 = (int)*v13;
    else
      v8 = *v13;
    goto LABEL_9;
  }
LABEL_8:
  v5 = *(_DWORD *)(a1 + 40);
  v6 = 8i64;
  v7 = *(__int64 **)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v7 + 1;
  v8 = *v7;
LABEL_9:
  if ( (v5 & 0x10) != 0 && v8 < 0 )
  {
    v8 = -v8;
    v5 |= 0x40u;
    *(_DWORD *)(a1 + 40) = v5;
  }
  if ( *(int *)(a1 + 48) >= 0 )
  {
    v14 = *(_QWORD *)(a1 + 8);
    *(_DWORD *)(a1 + 40) = v5 & 0xFFFFFFF7;
    sub_14000FEDC(a1 + 80, *(int *)(a1 + 48), v14);
  }
  else
  {
    *(_DWORD *)(a1 + 48) = 1;
  }
  if ( !v8 )
    *(_DWORD *)(a1 + 40) &= ~0x20u;
  *(_BYTE *)(a1 + 76) = 0;
  LOBYTE(v2) = a2;
  if ( v6 == 8 )
    sub_140010A54(a1, v8, v2);
  else
    sub_1400108B4(a1, (unsigned int)v8, v2);
  if ( (*(_DWORD *)(a1 + 40) & 0x80) != 0 && (!*(_DWORD *)(a1 + 72) || **(_BYTE **)(a1 + 64) != 48) )
  {
    *(_BYTE *)--*(_QWORD *)(a1 + 64) = 48;
    ++*(_DWORD *)(a1 + 72);
  }
  return 1;
}


// --- Function: sub_140010640 ---
char __fastcall sub_140010640(__int64 a1, char a2)
{
  __int64 v2; // r8
  int v5; // edx
  __int64 v6; // rdi
  __int64 *v7; // rcx
  __int64 v8; // rsi
  unsigned __int16 *v9; // rcx
  unsigned __int8 *v10; // rcx
  __int64 v11; // rax
  unsigned int *v13; // rcx
  __int64 v14; // r8

  v2 = *(unsigned int *)(a1 + 52);
  if ( (int)v2 > 5 )
  {
    v2 = (unsigned int)(v2 - 6);
    if ( (_DWORD)v2 )
    {
      v2 = (unsigned int)(v2 - 1);
      if ( (_DWORD)v2 )
      {
        v2 = (unsigned int)(v2 - 2);
        if ( (_DWORD)v2 )
          goto LABEL_6;
      }
    }
  }
  else if ( (_DWORD)v2 != 5 )
  {
    if ( !(_DWORD)v2 )
      goto LABEL_25;
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 1i64;
      v10 = *(unsigned __int8 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v10 + 8;
      if ( (v5 & 0x10) != 0 )
        v8 = (char)*v10;
      else
        v8 = *v10;
      goto LABEL_9;
    }
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 2i64;
      v9 = *(unsigned __int16 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v9 + 4;
      if ( (v5 & 0x10) != 0 )
        v8 = (__int16)*v9;
      else
        v8 = *v9;
      goto LABEL_9;
    }
LABEL_6:
    v2 = (unsigned int)(v2 - 1);
    if ( (_DWORD)v2 )
    {
      if ( (_DWORD)v2 != 1 )
      {
        v11 = *(_QWORD *)(a1 + 8);
        *(_BYTE *)(v11 + 48) = 1;
        *(_DWORD *)(v11 + 44) = 22;
        sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
        return 0;
      }
      goto LABEL_8;
    }
LABEL_25:
    v5 = *(_DWORD *)(a1 + 40);
    v6 = 4i64;
    v13 = *(unsigned int **)(a1 + 24);
    *(_QWORD *)(a1 + 24) = v13 + 2;
    if ( (v5 & 0x10) != 0 )
      v8 = (int)*v13;
    else
      v8 = *v13;
    goto LABEL_9;
  }
LABEL_8:
  v5 = *(_DWORD *)(a1 + 40);
  v6 = 8i64;
  v7 = *(__int64 **)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v7 + 1;
  v8 = *v7;
LABEL_9:
  if ( (v5 & 0x10) != 0 && v8 < 0 )
  {
    v8 = -v8;
    v5 |= 0x40u;
    *(_DWORD *)(a1 + 40) = v5;
  }
  if ( *(int *)(a1 + 48) >= 0 )
  {
    v14 = *(_QWORD *)(a1 + 8);
    *(_DWORD *)(a1 + 40) = v5 & 0xFFFFFFF7;
    sub_14000FEDC(a1 + 80, *(int *)(a1 + 48), v14);
  }
  else
  {
    *(_DWORD *)(a1 + 48) = 1;
  }
  if ( !v8 )
    *(_DWORD *)(a1 + 40) &= ~0x20u;
  *(_BYTE *)(a1 + 76) = 0;
  LOBYTE(v2) = a2;
  if ( v6 == 8 )
    sub_140010B04(a1, v8, v2);
  else
    sub_140010960(a1, (unsigned int)v8, v2);
  if ( (*(_DWORD *)(a1 + 40) & 0x80) != 0 && (!*(_DWORD *)(a1 + 72) || **(_BYTE **)(a1 + 64) != 48) )
  {
    *(_BYTE *)--*(_QWORD *)(a1 + 64) = 48;
    ++*(_DWORD *)(a1 + 72);
  }
  return 1;
}


// --- Function: sub_140010844 ---
_BYTE *__fastcall sub_140010844(__int64 a1, unsigned int a2)
{
  __int64 v2; // r8
  __int64 v4; // rax
  _BYTE *v5; // rdx
  _BYTE *i; // r8
  int v7; // eax
  char v8; // al
  _BYTE *result; // rax

  v2 = a1 + 80;
  if ( *(_QWORD *)(a1 + 1112) )
  {
    v2 = *(_QWORD *)(a1 + 1112);
    v4 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v4 = 512i64;
  }
  v5 = (_BYTE *)(v4 + v2 - 1);
  *(_QWORD *)(a1 + 64) = v5;
  for ( i = v5; ; i = *(_BYTE **)(a1 + 64) )
  {
    v7 = *(_DWORD *)(a1 + 48);
    if ( v7 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v7 - 1;
    v8 = a2 & 7;
    a2 >>= 3;
    *i = v8 + 48;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v5 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_1400108B4 ---
_BYTE *__fastcall sub_1400108B4(__int64 a1, unsigned int a2, char a3)
{
  __int64 v3; // rax
  __int64 v5; // rcx
  __int64 v8; // rax
  char *v9; // r8
  char *i; // r10
  int v11; // eax
  char v12; // al
  _BYTE *result; // rax

  v3 = *(_QWORD *)(a1 + 1112);
  v5 = a1 + 80;
  if ( v3 )
  {
    v5 = v3;
    v8 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v8 = 512i64;
  }
  v9 = (char *)(v8 + v5 - 1);
  *(_QWORD *)(a1 + 64) = v9;
  for ( i = v9; ; i = *(char **)(a1 + 64) )
  {
    v11 = *(_DWORD *)(a1 + 48);
    if ( v11 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v11 - 1;
    v12 = a2 % 0xA + 48;
    a2 /= 0xAu;
    if ( v12 > 57 )
      v12 += 32 * (a3 ^ 1) + 7;
    *i = v12;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v9 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140010960 ---
_BYTE *__fastcall sub_140010960(__int64 a1, unsigned int a2, char a3)
{
  __int64 v3; // r9
  __int64 v6; // rax
  unsigned __int8 *v7; // rdx
  unsigned __int8 *i; // r8
  int v9; // eax
  char v10; // al
  unsigned __int8 v11; // al
  _BYTE *result; // rax

  v3 = a1 + 80;
  if ( *(_QWORD *)(a1 + 1112) )
  {
    v3 = *(_QWORD *)(a1 + 1112);
    v6 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v6 = 512i64;
  }
  v7 = (unsigned __int8 *)(v6 + v3 - 1);
  *(_QWORD *)(a1 + 64) = v7;
  for ( i = v7; ; i = *(unsigned __int8 **)(a1 + 64) )
  {
    v9 = *(_DWORD *)(a1 + 48);
    if ( v9 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v9 - 1;
    v10 = a2 & 0xF;
    a2 >>= 4;
    v11 = v10 + 48;
    if ( v11 > 0x39u )
      v11 += 32 * (a3 ^ 1) + 7;
    *i = v11;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v7 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_1400109E4 ---
_BYTE *__fastcall sub_1400109E4(__int64 a1, unsigned __int64 a2)
{
  __int64 v2; // r8
  __int64 v4; // rax
  _BYTE *v5; // rdx
  _BYTE *i; // r8
  int v7; // eax
  char v8; // al
  _BYTE *result; // rax

  v2 = a1 + 80;
  if ( *(_QWORD *)(a1 + 1112) )
  {
    v2 = *(_QWORD *)(a1 + 1112);
    v4 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v4 = 512i64;
  }
  v5 = (_BYTE *)(v4 + v2 - 1);
  *(_QWORD *)(a1 + 64) = v5;
  for ( i = v5; ; i = *(_BYTE **)(a1 + 64) )
  {
    v7 = *(_DWORD *)(a1 + 48);
    if ( v7 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v7 - 1;
    v8 = a2 & 7;
    a2 >>= 3;
    *i = v8 + 48;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v5 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140010A54 ---
_BYTE *__fastcall sub_140010A54(__int64 a1, unsigned __int64 a2, char a3)
{
  __int64 v3; // rax
  __int64 v5; // rcx
  __int64 v8; // rax
  char *v9; // r8
  char *i; // r10
  int v11; // eax
  char v12; // al
  _BYTE *result; // rax

  v3 = *(_QWORD *)(a1 + 1112);
  v5 = a1 + 80;
  if ( v3 )
  {
    v5 = v3;
    v8 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v8 = 512i64;
  }
  v9 = (char *)(v8 + v5 - 1);
  *(_QWORD *)(a1 + 64) = v9;
  for ( i = v9; ; i = *(char **)(a1 + 64) )
  {
    v11 = *(_DWORD *)(a1 + 48);
    if ( v11 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v11 - 1;
    v12 = a2 % 0xA + 48;
    a2 /= 0xAui64;
    if ( v12 > 57 )
      v12 += 32 * (a3 ^ 1) + 7;
    *i = v12;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v9 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140010B04 ---
_BYTE *__fastcall sub_140010B04(__int64 a1, unsigned __int64 a2, char a3)
{
  __int64 v3; // r9
  __int64 v6; // rax
  unsigned __int8 *v7; // rdx
  unsigned __int8 *i; // r8
  int v9; // eax
  char v10; // al
  unsigned __int8 v11; // al
  _BYTE *result; // rax

  v3 = a1 + 80;
  if ( *(_QWORD *)(a1 + 1112) )
  {
    v3 = *(_QWORD *)(a1 + 1112);
    v6 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v6 = 512i64;
  }
  v7 = (unsigned __int8 *)(v6 + v3 - 1);
  *(_QWORD *)(a1 + 64) = v7;
  for ( i = v7; ; i = *(unsigned __int8 **)(a1 + 64) )
  {
    v9 = *(_DWORD *)(a1 + 48);
    if ( v9 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v9 - 1;
    v10 = a2 & 0xF;
    a2 >>= 4;
    v11 = v10 + 48;
    if ( v11 > 0x39u )
      v11 += 32 * (a3 ^ 1) + 7;
    *i = v11;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v7 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140010B88 ---
__int64 __fastcall sub_140010B88(__int64 **a1)
{
  __int64 **v1; // rbx
  __int64 *v2; // r14
  __int64 v3; // r15
  char v4; // si
  __int64 v5; // rdi
  __int64 v6; // r9
  __int64 v7; // r11
  __int64 v8; // r10
  __int64 v9; // rcx
  __int64 v10; // rcx
  __int64 v12[4]; // [rsp+28h] [rbp-E0h] BYREF
  int v13; // [rsp+48h] [rbp-C0h]
  int v14; // [rsp+4Ch] [rbp-BCh]
  int v15; // [rsp+50h] [rbp-B8h]
  int v16; // [rsp+54h] [rbp-B4h]
  int v17; // [rsp+58h] [rbp-B0h]
  __int16 v18; // [rsp+60h] [rbp-A8h]
  int v19; // [rsp+70h] [rbp-98h]
  char v20; // [rsp+74h] [rbp-94h]
  LPVOID lpMem[2]; // [rsp+478h] [rbp+370h]
  __int64 v22; // [rsp+488h] [rbp+380h]
  int v23; // [rsp+490h] [rbp+388h]

  v1 = a1;
  v2 = a1[1];
  v3 = **a1;
  v4 = sub_14001B930(v3);
  v5 = *v1[4];
  v6 = **v1;
  v7 = *v1[3];
  v8 = *v1[2];
  v9 = (__int64)v1[1];
  v13 = 0;
  v15 = 0;
  v16 = 0;
  v17 = 0;
  v18 = 0;
  v19 = 0;
  v23 = 0;
  v12[1] = v9;
  LOBYTE(v14) = 0;
  v20 = 0;
  *(_OWORD *)lpMem = 0i64;
  v22 = v6;
  v12[0] = v8;
  v12[2] = v7;
  v12[3] = v5;
  LODWORD(v1) = sub_140010DA0(v12);
  sub_140018D90(lpMem[1]);
  lpMem[1] = 0i64;
  LOBYTE(v10) = v4;
  sub_14001B9F8(v10, v3, v2);
  return (unsigned int)v1;
}


// --- Function: sub_140010CA4 ---
char __fastcall sub_140010CA4(char *a1, __int64 a2)
{
  char v2; // r9
  char result; // al
  char v4; // dl
  _BYTE *v5; // rcx
  _BYTE *v6; // r8
  _BYTE *v7; // rdx
  __int64 v8; // r8

  v2 = ***(_BYTE ***)(*(_QWORD *)a2 + 248i64);
  result = *a1;
  if ( *a1 )
  {
    v4 = *a1;
    do
    {
      result = v4;
      if ( v4 == v2 )
        break;
      result = *++a1;
      v4 = *a1;
    }
    while ( *a1 );
  }
  v5 = a1 + 1;
  if ( result )
  {
    while ( *v5 && ((*v5 - 69) & 0xDF) != 0 )
      ++v5;
    v6 = v5;
    do
      --v5;
    while ( *v5 == 48 );
    v7 = v5 - 1;
    if ( *v5 != v2 )
      v7 = v5;
    v8 = v6 - v7;
    do
    {
      result = (v7++)[v8];
      *v7 = result;
    }
    while ( result );
  }
  return result;
}


// --- Function: sub_140010D10 ---
char __fastcall sub_140010D10(__int64 a1, _DWORD *a2, __int64 a3, __int64 a4)
{
  __int64 v4; // rbp
  __int64 v6; // rax
  __int64 v7; // rbx
  char v8; // cl
  __int64 v9; // rax
  char result; // al
  _QWORD v11[3]; // [rsp+20h] [rbp-18h] BYREF
  unsigned __int64 v12; // [rsp+40h] [rbp+8h] BYREF

  v4 = *(_QWORD *)(a1 + 8);
  v6 = *(_QWORD *)(a1 + 16) - 1i64;
  v11[1] = &v12;
  v7 = *(_QWORD *)(v4 + 44);
  LOBYTE(a4) = 1;
  v12 = v6;
  v11[0] = v6;
  *a2 = sub_14000FF84(v4, (__int64)v11, 10i64, a4);
  v8 = 0;
  v9 = *(_QWORD *)(a1 + 8);
  if ( (!*(_BYTE *)(v9 + 48) || *(_DWORD *)(v9 + 44) != 34) && v12 >= *(_QWORD *)(a1 + 16) )
  {
    *(_QWORD *)(a1 + 16) = v12;
    v8 = 1;
  }
  result = v8;
  *(_QWORD *)(v4 + 44) = v7;
  return result;
}


// --- Function: sub_140010DA0 ---
__int64 __fastcall sub_140010DA0(__int64 a1)
{
  __int64 v1; // rax
  __int64 v3; // r8
  __int64 v4; // r9
  _BYTE *v5; // rcx
  __int64 v6; // rcx
  int v7; // eax
  unsigned __int8 v8; // cl
  int v9; // eax
  char v10; // al
  _DWORD *v11; // rdx
  int *v12; // rcx
  int v13; // eax
  int *v14; // rcx
  int v15; // eax
  __int64 v17; // rdi
  _BYTE *v18; // rax
  _BYTE *v19; // rax
  __int64 v20; // rax
  __int64 v21; // rax

  v1 = *(_QWORD *)(a1 + 8);
  if ( !*(_QWORD *)(a1 + 1120) )
  {
    *(_BYTE *)(v1 + 48) = 1;
    *(_DWORD *)(v1 + 44) = 22;
LABEL_67:
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, v1);
    return 0xFFFFFFFFi64;
  }
  if ( !(unsigned __int8)sub_140011D68() )
    return 0xFFFFFFFFi64;
  v5 = *(_BYTE **)(a1 + 16);
  if ( !v5 )
  {
    v6 = *(_QWORD *)(a1 + 8);
    *(_BYTE *)(v6 + 48) = 1;
    *(_DWORD *)(v6 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
    return 0xFFFFFFFFi64;
  }
  v7 = *(_DWORD *)(a1 + 1128) + 1;
  *(_DWORD *)(a1 + 1128) = v7;
  if ( v7 == 2 )
    return *(unsigned int *)(a1 + 32);
  while ( 2 )
  {
    *(_DWORD *)(a1 + 72) = 0;
    *(_BYTE *)(a1 + 36) = 0;
    LOBYTE(v3) = *v5++;
    while ( 1 )
    {
      *(_QWORD *)(a1 + 16) = v5;
      *(_BYTE *)(a1 + 57) = v3;
      if ( !(_BYTE)v3 || *(int *)(a1 + 32) < 0 )
        break;
      if ( (unsigned __int8)(v3 - 32) > 0x5Au )
        v8 = 0;
      else
        v8 = byte_140030D70[2 * (((_BYTE)v3 - 32) & 0x7F) + 1];
      v9 = byte_140030D70[2 * ((*(_BYTE *)(a1 + 36) + 8 * v8) & 0x7F)];
      *(_BYTE *)(a1 + 36) = v9;
      if ( (unsigned __int8)v9 >= 8u )
        goto LABEL_66;
      if ( (_BYTE)v9 )
      {
        if ( v9 == 1 )
        {
          *(_QWORD *)(a1 + 40) = 0i64;
          *(_BYTE *)(a1 + 56) = 0;
          *(_DWORD *)(a1 + 48) = -1;
          *(_DWORD *)(a1 + 52) = 0;
          *(_BYTE *)(a1 + 76) = 0;
          goto LABEL_61;
        }
        if ( v9 == 2 )
        {
          switch ( (_BYTE)v3 )
          {
            case ' ':
              *(_DWORD *)(a1 + 40) |= 2u;
              break;
            case '#':
              *(_DWORD *)(a1 + 40) |= 0x20u;
              break;
            case '+':
              *(_DWORD *)(a1 + 40) |= 1u;
              break;
            case '-':
              *(_DWORD *)(a1 + 40) |= 4u;
              break;
            case '0':
              *(_DWORD *)(a1 + 40) |= 8u;
              break;
          }
          goto LABEL_61;
        }
        if ( v9 == 3 )
        {
          if ( (_BYTE)v3 != 42 )
          {
            v11 = (_DWORD *)(a1 + 44);
            goto LABEL_24;
          }
          v14 = *(int **)(a1 + 24);
          *(_QWORD *)(a1 + 24) = v14 + 2;
          v15 = *v14;
          *(_DWORD *)(a1 + 44) = *v14;
          if ( v15 < 0 )
          {
            *(_DWORD *)(a1 + 40) |= 4u;
            *(_DWORD *)(a1 + 44) = -v15;
          }
        }
        else
        {
          if ( v9 == 4 )
          {
            *(_DWORD *)(a1 + 48) = 0;
            goto LABEL_61;
          }
          if ( v9 != 5 )
          {
            if ( v9 == 6 )
              v10 = sub_140011124(a1);
            else
              v10 = sub_1400112AC(a1);
LABEL_33:
            if ( !v10 )
              return 0xFFFFFFFFi64;
            goto LABEL_61;
          }
          if ( (_BYTE)v3 != 42 )
          {
            v11 = (_DWORD *)(a1 + 48);
LABEL_24:
            v10 = sub_140010D10(a1, v11, v3, v4);
            goto LABEL_33;
          }
          v12 = *(int **)(a1 + 24);
          *(_QWORD *)(a1 + 24) = v12 + 2;
          v13 = *v12;
          *(_DWORD *)(a1 + 48) = *v12;
          if ( v13 < 0 )
            *(_DWORD *)(a1 + 48) = -1;
        }
        v10 = 1;
        goto LABEL_33;
      }
      v17 = *(_QWORD *)(a1 + 8);
      *(_BYTE *)(a1 + 76) = 0;
      if ( !*(_BYTE *)(v17 + 40) )
        sub_140011CF0(v17);
      v3 = *(char *)(a1 + 57);
      v4 = v3;
      if ( (int)v3 >= -1 && *(__int16 *)(**(_QWORD **)(v17 + 24) + 2 * v3) < 0 )
      {
        if ( ((v3 = *(_QWORD *)(a1 + 8), (*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) == 0)
           || *(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64))
          && putc_nolock(v4, *(FILE **)(a1 + 1120)) == -1 )
        {
          *(_DWORD *)(a1 + 32) = -1;
        }
        else
        {
          ++*(_DWORD *)(a1 + 32);
        }
        v18 = *(_BYTE **)(a1 + 16);
        LOBYTE(v3) = *v18;
        *(_QWORD *)(a1 + 16) = v18 + 1;
        *(_BYTE *)(a1 + 57) = v3;
        if ( !(_BYTE)v3 )
        {
          v20 = *(_QWORD *)(a1 + 8);
          *(_BYTE *)(v20 + 48) = 1;
          *(_DWORD *)(v20 + 44) = 22;
          sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
LABEL_66:
          v21 = *(_QWORD *)(a1 + 8);
          *(_BYTE *)(v21 + 48) = 1;
          *(_DWORD *)(v21 + 44) = 22;
          v1 = *(_QWORD *)(a1 + 8);
          goto LABEL_67;
        }
      }
      if ( ((*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) == 0 || *(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64))
        && putc_nolock((char)v3, *(FILE **)(a1 + 1120)) == -1 )
      {
        *(_DWORD *)(a1 + 32) = -1;
      }
      else
      {
        ++*(_DWORD *)(a1 + 32);
      }
LABEL_61:
      v19 = *(_BYTE **)(a1 + 16);
      LOBYTE(v3) = *v19;
      v5 = v19 + 1;
    }
    if ( ++*(_DWORD *)(a1 + 1128) != 2 )
      continue;
    return *(unsigned int *)(a1 + 32);
  }
}


// --- Function: sub_140011124 ---
char __fastcall sub_140011124(__int64 a1)
{
  unsigned __int64 v1; // rax
  char v2; // al
  __int64 v4; // rax
  _BYTE *v5; // rax
  int v6; // eax
  _BYTE *v7; // rax
  char *v8; // r8
  char v9; // al
  __int64 v10; // rdx

  v2 = *(_BYTE *)(a1 + 57);
  if ( v2 == 70 )
  {
    if ( (*(_BYTE *)a1 & 8) == 0 )
    {
      *(_BYTE *)(a1 + 36) = 7;
      return sub_1400112AC(a1);
    }
    return 1;
  }
  if ( v2 == 78 )
  {
    if ( (*(_BYTE *)a1 & 8) == 0 )
    {
      *(_BYTE *)(a1 + 36) = 8;
LABEL_7:
      v4 = *(_QWORD *)(a1 + 8);
      *(_BYTE *)(v4 + 48) = 1;
      *(_DWORD *)(v4 + 44) = 22;
      sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
      return 0;
    }
  }
  else
  {
    if ( *(_DWORD *)(a1 + 52) )
      goto LABEL_7;
    switch ( v2 )
    {
      case 'I':
        v8 = *(char **)(a1 + 16);
        v9 = *v8;
        if ( *v8 == 51 && v8[1] == 50 )
        {
          *(_DWORD *)(a1 + 52) = 10;
          *(_QWORD *)(a1 + 16) = v8 + 2;
        }
        else if ( v9 == 54 )
        {
          if ( v8[1] == 52 )
          {
            *(_DWORD *)(a1 + 52) = 11;
            *(_QWORD *)(a1 + 16) = v8 + 2;
          }
        }
        else
        {
          LOBYTE(v1) = v9 - 88;
          if ( (unsigned __int8)v1 <= 0x20u )
          {
            v10 = 0x120821001i64;
            if ( _bittest64(&v10, v1) )
              *(_DWORD *)(a1 + 52) = 9;
          }
        }
        return 1;
      case 'L':
        *(_DWORD *)(a1 + 52) = 8;
        return 1;
      case 'T':
        *(_DWORD *)(a1 + 52) = 13;
        return 1;
      case 'h':
        v7 = *(_BYTE **)(a1 + 16);
        if ( *v7 == 104 )
        {
          *(_QWORD *)(a1 + 16) = v7 + 1;
          v6 = 1;
        }
        else
        {
          v6 = 2;
        }
        break;
      case 'j':
        *(_DWORD *)(a1 + 52) = 5;
        return 1;
      case 'l':
        v5 = *(_BYTE **)(a1 + 16);
        if ( *v5 == 108 )
        {
          *(_QWORD *)(a1 + 16) = v5 + 1;
          v6 = 4;
        }
        else
        {
          v6 = 3;
        }
        break;
      default:
        switch ( v2 )
        {
          case 't':
            *(_DWORD *)(a1 + 52) = 7;
            break;
          case 'w':
            *(_DWORD *)(a1 + 52) = 12;
            break;
          case 'z':
            *(_DWORD *)(a1 + 52) = 6;
            break;
        }
        return 1;
    }
    *(_DWORD *)(a1 + 52) = v6;
  }
  return 1;
}


// --- Function: sub_1400112AC ---
char __fastcall sub_1400112AC(__int64 a1)
{
  int v2; // ecx
  char v3; // si
  int v4; // ecx
  int v5; // ecx
  int v6; // ecx
  int v7; // ecx
  char v8; // al
  int v9; // ecx
  int v10; // ecx
  int v11; // ecx
  int v12; // ecx
  char v13; // dl
  __int64 v15; // rdi
  int v16; // edx
  char v17; // cl
  char v18; // r8
  int v19; // er15
  int v20; // esi
  int v21; // ecx
  FILE **v22; // r14
  _DWORD *v23; // rsi
  int v24; // ecx
  int v25; // edi
  int v26; // ecx
  __int64 v27; // rdi
  unsigned __int16 *v28; // r12
  int v29; // ecx
  int v30; // esi
  _DWORD *v31; // rdi
  __int64 v32; // r14
  __int64 v33; // rdx
  __int64 v34; // rax
  int v35; // edi
  __int64 v36; // r14
  int v37; // er9
  _DWORD *v38; // r9
  int v39; // er8
  int v40; // edi
  int v41; // ecx
  __int64 v42[2]; // [rsp+38h] [rbp-28h] BYREF
  char v43[8]; // [rsp+48h] [rbp-18h] BYREF

  v42[1] = -2i64;
  v2 = *(char *)(a1 + 57);
  v3 = 120;
  if ( v2 <= 100 )
  {
    if ( v2 != 100 )
    {
      if ( v2 <= 83 )
      {
        if ( v2 != 83 )
        {
          v4 = v2 - 65;
          if ( v4 )
          {
            v5 = v4 - 2;
            if ( v5 )
            {
              v6 = v5 - 2;
              if ( v6 )
              {
                v7 = v6 - 1;
                if ( v7 )
                {
                  if ( v7 != 1 )
                    return 0;
                }
              }
              goto LABEL_10;
            }
            goto LABEL_15;
          }
LABEL_10:
          v8 = sub_140011860(a1);
          goto LABEL_39;
        }
        goto LABEL_35;
      }
      if ( v2 != 88 )
      {
        switch ( v2 )
        {
          case 'Z':
            v8 = sub_1400117E4(a1);
            goto LABEL_39;
          case 'a':
            goto LABEL_10;
          case 'c':
LABEL_15:
            v8 = sub_140011ABC(a1, 0i64);
            goto LABEL_39;
        }
        return 0;
      }
      goto LABEL_37;
    }
    goto LABEL_25;
  }
  if ( v2 > 111 )
  {
    if ( v2 == 112 )
    {
      *(_DWORD *)(a1 + 48) = 16;
      *(_DWORD *)(a1 + 52) = 11;
LABEL_37:
      v13 = 1;
LABEL_38:
      v8 = sub_140010640(a1, v13);
      goto LABEL_39;
    }
    if ( v2 == 115 )
    {
LABEL_35:
      v8 = sub_140011C48(a1);
      goto LABEL_39;
    }
    if ( v2 != 117 )
    {
      if ( v2 != 120 )
        return 0;
      v13 = 0;
      goto LABEL_38;
    }
LABEL_26:
    v8 = sub_14001043C(a1, 0);
    goto LABEL_39;
  }
  if ( v2 != 111 )
  {
    v9 = v2 - 101;
    if ( !v9 )
      goto LABEL_10;
    v10 = v9 - 1;
    if ( !v10 )
      goto LABEL_10;
    v11 = v10 - 1;
    if ( !v11 )
      goto LABEL_10;
    v12 = v11 - 2;
    if ( v12 )
    {
      if ( v12 == 5 )
      {
        v8 = sub_140011B90(a1);
        goto LABEL_39;
      }
      return 0;
    }
LABEL_25:
    *(_DWORD *)(a1 + 40) |= 0x10u;
    goto LABEL_26;
  }
  if ( (*(_DWORD *)(a1 + 40) & 0x20) != 0 )
    *(_DWORD *)(a1 + 40) |= 0x80u;
  v8 = sub_140010238(a1, 0);
LABEL_39:
  if ( !v8 )
    return 0;
  if ( !*(_BYTE *)(a1 + 56) )
  {
    LOWORD(v42[0]) = 0;
    BYTE2(v42[0]) = 0;
    v15 = 0i64;
    v16 = *(_DWORD *)(a1 + 40);
    if ( (v16 & 0x10) == 0 )
      goto LABEL_50;
    if ( (v16 & 0x40) != 0 )
    {
      LOBYTE(v42[0]) = 45;
    }
    else if ( (*(_BYTE *)(a1 + 40) & 1) != 0 )
    {
      LOBYTE(v42[0]) = 43;
    }
    else
    {
      if ( (v16 & 2) == 0 )
        goto LABEL_50;
      LOBYTE(v42[0]) = 32;
    }
    v15 = 1i64;
LABEL_50:
    v17 = *(_BYTE *)(a1 + 57);
    if ( ((v17 - 88) & 0xDF) != 0 || (v18 = 1, (v16 & 0x20) == 0) )
      v18 = 0;
    if ( v18 || ((v17 - 65) & 0xDF) == 0 )
    {
      *((_BYTE *)v42 + v15) = 48;
      if ( v17 == 88 || v17 == 65 )
        v3 = 88;
      *((_BYTE *)v42 + v15 + 1) = v3;
      LODWORD(v15) = v15 + 2;
    }
    v19 = *(_DWORD *)(a1 + 44) - *(_DWORD *)(a1 + 72) - v15;
    if ( (v16 & 0xC) == 0 )
    {
      v20 = 0;
      if ( v19 > 0 )
      {
        while ( (*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) != 0
             && !*(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64)
             || putc_nolock(32, *(FILE **)(a1 + 1120)) != -1 )
        {
          v21 = *(_DWORD *)(a1 + 32);
          *(_DWORD *)(a1 + 32) = v21 + 1;
          if ( v21 != -2 && ++v20 < v19 )
            continue;
          goto LABEL_68;
        }
        *(_DWORD *)(a1 + 32) = -1;
      }
    }
LABEL_68:
    v22 = (FILE **)(a1 + 1120);
    v23 = (_DWORD *)(a1 + 32);
    if ( (*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) == 0 || *(_QWORD *)&(*v22)->_cnt )
      sub_140011E04(a1 + 1120, (unsigned int)v42, v15, a1 + 32, *(_QWORD *)(a1 + 8));
    else
      *v23 += v15;
    v24 = *(_DWORD *)(a1 + 40);
    if ( (v24 & 8) != 0 && (v24 & 4) == 0 )
    {
      v25 = 0;
      if ( v19 > 0 )
      {
        while ( (HIDWORD((*v22)->_base) & 0x1000) != 0 && !*(_QWORD *)&(*v22)->_cnt || putc_nolock(48, *v22) != -1 )
        {
          v26 = (*v23)++;
          if ( v26 != -2 && ++v25 < v19 )
            continue;
          goto LABEL_82;
        }
        *v23 = -1;
      }
    }
LABEL_82:
    if ( *(_BYTE *)(a1 + 76) && *(int *)(a1 + 72) > 0 )
    {
      v27 = *(_QWORD *)(a1 + 8);
      if ( !*(_BYTE *)(v27 + 40) )
        sub_140011CF0(*(_QWORD *)(a1 + 8));
      v28 = *(unsigned __int16 **)(a1 + 64);
      v29 = *(_DWORD *)(a1 + 72);
      if ( *(_DWORD *)(*(_QWORD *)(v27 + 24) + 12i64) == 65001 )
      {
        v42[0] = 0i64;
        v30 = 0;
        if ( v29 )
        {
          v31 = (_DWORD *)(a1 + 32);
          v32 = a1 + 1120;
          while ( 1 )
          {
            v33 = *v28++;
            v34 = sub_14001B600(v43, v33, v42, *(_QWORD *)(a1 + 8));
            if ( v34 == -1 )
              break;
            if ( (*(_DWORD *)(*(_QWORD *)v32 + 20i64) & 0x1000) == 0 || *(_QWORD *)(*(_QWORD *)v32 + 8i64) )
              sub_140011E04(a1 + 1120, (unsigned int)v43, v34, a1 + 32, *(_QWORD *)(a1 + 8));
            else
              *v31 += v34;
            if ( ++v30 == *(_DWORD *)(a1 + 72) )
              goto LABEL_112;
          }
          *v31 = -1;
        }
      }
      else
      {
        v35 = 0;
        if ( v29 )
        {
          v36 = a1 + 1120;
          while ( 1 )
          {
            LODWORD(v42[0]) = 0;
            v37 = *v28++;
            if ( (unsigned int)sub_14001B0E0((unsigned int)v42, (unsigned int)v43, 6, v37, *(_QWORD *)(a1 + 8))
              || !LODWORD(v42[0]) )
            {
              break;
            }
            if ( (*(_DWORD *)(*(_QWORD *)v36 + 20i64) & 0x1000) == 0 || *(_QWORD *)(*(_QWORD *)v36 + 8i64) )
              sub_140011E04(a1 + 1120, (unsigned int)v43, v42[0], a1 + 32, *(_QWORD *)(a1 + 8));
            else
              *(_DWORD *)(a1 + 32) += LODWORD(v42[0]);
            if ( ++v35 == *(_DWORD *)(a1 + 72) )
              goto LABEL_112;
          }
          *(_DWORD *)(a1 + 32) = -1;
        }
      }
    }
    else
    {
      v38 = (_DWORD *)(a1 + 32);
      v39 = *(_DWORD *)(a1 + 72);
      if ( (*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) == 0 || *(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64) )
        sub_140011E04(a1 + 1120, *(_QWORD *)(a1 + 64), v39, (_DWORD)v38, *(_QWORD *)(a1 + 8));
      else
        *v38 += v39;
    }
LABEL_112:
    if ( *(int *)(a1 + 32) >= 0 && (*(_DWORD *)(a1 + 40) & 4) != 0 )
    {
      v40 = 0;
      if ( v19 > 0 )
      {
        while ( (*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) != 0
             && !*(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64)
             || putc_nolock(32, *(FILE **)(a1 + 1120)) != -1 )
        {
          v41 = *(_DWORD *)(a1 + 32);
          *(_DWORD *)(a1 + 32) = v41 + 1;
          if ( v41 != -2 && ++v40 < v19 )
            continue;
          return 1;
        }
        *(_DWORD *)(a1 + 32) = -1;
      }
    }
  }
  return 1;
}


// --- Function: sub_1400117E4 ---
char __fastcall sub_1400117E4(__int64 a1)
{
  unsigned __int16 **v1; // rdx
  unsigned __int16 *v2; // r9
  __int64 v3; // r10
  bool v4; // al
  bool v5; // zf
  unsigned int v6; // eax

  v1 = *(unsigned __int16 ***)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v1 + 1;
  v2 = *v1;
  if ( !*v1 || (v3 = *((_QWORD *)v2 + 1)) == 0 )
  {
    v6 = 6;
    *(_QWORD *)(a1 + 64) = "(null)";
    goto LABEL_13;
  }
  if ( *(_DWORD *)(a1 + 52) != 2 )
  {
    if ( *(_DWORD *)(a1 + 52) == 3 || *(_DWORD *)(a1 + 52) == 12 )
    {
      v4 = 1;
      goto LABEL_10;
    }
    if ( *(_DWORD *)(a1 + 52) != 13 )
    {
      v4 = ((*(_BYTE *)(a1 + 57) - 99) & 0xEF) != 0;
      goto LABEL_10;
    }
  }
  v4 = 0;
LABEL_10:
  *(_QWORD *)(a1 + 64) = v3;
  v5 = !v4;
  v6 = *v2;
  if ( v5 )
  {
LABEL_13:
    *(_BYTE *)(a1 + 76) = 0;
    goto LABEL_14;
  }
  *(_BYTE *)(a1 + 76) = 1;
  v6 >>= 1;
LABEL_14:
  *(_DWORD *)(a1 + 72) = v6;
  return 1;
}


// --- Function: sub_140011860 ---
char __fastcall sub_140011860(__int64 a1)
{
  int v2; // eax
  __int64 v3; // rdi
  char v4; // al
  __int64 *v5; // rdx
  int v6; // er10
  __int64 v7; // rax
  int v8; // er8
  __int64 v9; // r9
  __int64 v10; // rax
  __int64 *v11; // rcx
  __int64 v12; // rdx
  __int64 v13; // r11
  __int64 v14; // rdi
  int v15; // esi
  __int64 v16; // rcx
  unsigned __int64 v17; // rax
  __int64 v18; // rdi
  unsigned __int8 *v19; // r9
  _QWORD *v20; // r10
  __int64 v21; // r8
  __int64 v22; // rax
  bool v23; // zf
  _BYTE *v24; // rdx
  char *v25; // rdx
  char v26; // al
  char v27; // cl
  __int64 v28; // rdi
  char *v29; // rcx
  char v30; // al
  __int64 v31; // rdx
  __int64 v32; // rdx
  char result; // al
  __int64 v34; // [rsp+60h] [rbp+8h] BYREF

  *(_DWORD *)(a1 + 40) |= 0x10u;
  v2 = *(_DWORD *)(a1 + 48);
  if ( v2 >= 0 )
  {
    if ( !v2 && (*(_BYTE *)(a1 + 57) == 103 || *(_BYTE *)(a1 + 57) == 71) )
    {
      *(_DWORD *)(a1 + 48) = 1;
      v2 = 1;
    }
  }
  else
  {
    v2 = ((*(_BYTE *)(a1 + 57) - 65) & 0xDF) != 0 ? 6 : 13;
    *(_DWORD *)(a1 + 48) = v2;
  }
  v3 = a1 + 80;
  v4 = sub_14000FEDC(a1 + 80, v2 + 349, *(_QWORD *)(a1 + 8));
  v5 = (__int64 *)(a1 + 1112);
  v6 = 512;
  if ( v4 )
  {
    v8 = *(_DWORD *)(a1 + 48);
    v9 = v3;
  }
  else
  {
    if ( *v5 )
      v7 = *(_QWORD *)(a1 + 1104) >> 1;
    else
      LODWORD(v7) = 512;
    v8 = v7 - 349;
    *(_DWORD *)(a1 + 48) = v7 - 349;
    v9 = a1 + 80;
  }
  v10 = *(_QWORD *)(v3 + 1032);
  if ( !v10 )
    v10 = v3;
  *(_QWORD *)(a1 + 64) = v10;
  v11 = *(__int64 **)(a1 + 24);
  v34 = 0i64;
  *(_QWORD *)(a1 + 24) = v11 + 1;
  v12 = *v5;
  v13 = *(_QWORD *)(a1 + 8);
  v14 = *(_QWORD *)a1;
  v15 = *(char *)(a1 + 57);
  v34 = *v11;
  if ( v12 )
  {
    v9 = v12 + (*(_QWORD *)(v9 + 1024) >> 1);
    v16 = *(_QWORD *)(a1 + 1104) >> 1;
    v6 = v16;
  }
  else
  {
    LODWORD(v9) = v9 + 512;
    LODWORD(v12) = a1 + 80;
    v16 = 512i64;
  }
  sub_14001ADF8((unsigned int)&v34, v12, v6, v9, v16, v15, v8, v14, 1, v13);
  v17 = *(_DWORD *)(a1 + 40) >> 5;
  if ( (*(_DWORD *)(a1 + 40) & 0x20) != 0 && !*(_DWORD *)(a1 + 48) )
  {
    v18 = *(_QWORD *)(a1 + 8);
    if ( !*(_BYTE *)(v18 + 40) )
      sub_140011CF0(*(_QWORD *)(a1 + 8));
    v19 = *(unsigned __int8 **)(a1 + 64);
    v20 = *(_QWORD **)(v18 + 24);
    v21 = *v19;
    if ( *(_BYTE *)(v21 + v20[34]) != 101 )
    {
      do
        v21 = *++v19;
      while ( (*(_BYTE *)(*v20 + 2 * v21) & 4) != 0 );
    }
    v22 = v20[34];
    v23 = *(_BYTE *)((unsigned __int8)v21 + v22) == 120;
    if ( *(_BYTE *)((unsigned __int8)v21 + v22) == 120 )
      LOBYTE(v21) = v19[2];
    v17 = v20[31];
    v24 = v19 + 2;
    if ( !v23 )
      v24 = v19;
    *v24 = **(_BYTE **)v17;
    v25 = v24 + 1;
    do
    {
      v26 = *v25;
      v27 = v21;
      *v25++ = v21;
      LOBYTE(v21) = v26;
    }
    while ( v27 );
  }
  if ( ((*(_BYTE *)(a1 + 57) - 71) & 0xDF) == 0 )
  {
    v17 = *(_DWORD *)(a1 + 40) >> 5;
    if ( (*(_DWORD *)(a1 + 40) & 0x20) == 0 )
    {
      v28 = *(_QWORD *)(a1 + 8);
      if ( !*(_BYTE *)(v28 + 40) )
        sub_140011CF0(*(_QWORD *)(a1 + 8));
      sub_140010CA4(*(char **)(a1 + 64), v28 + 24);
    }
  }
  v29 = *(char **)(a1 + 64);
  v30 = *v29;
  if ( *v29 == 45 )
  {
    *(_DWORD *)(a1 + 40) |= 0x40u;
    *(_QWORD *)(a1 + 64) = ++v29;
    v30 = *v29;
  }
  LOBYTE(v17) = v30 - 73;
  if ( (unsigned __int8)v17 <= 0x25u )
  {
    v31 = 0x2100000021i64;
    if ( _bittest64(&v31, v17) )
    {
      *(_DWORD *)(a1 + 40) &= ~8u;
      *(_BYTE *)(a1 + 57) = 115;
    }
  }
  v32 = -1i64;
  do
    ++v32;
  while ( v29[v32] );
  result = 1;
  *(_DWORD *)(a1 + 72) = v32;
  return result;
}


// --- Function: sub_140011ABC ---
char __fastcall sub_140011ABC(__int64 a1)
{
  char v1; // dl
  int v3; // ecx
  int v4; // ecx
  unsigned __int16 *v5; // rcx
  __int64 v6; // rdx
  __int64 v7; // r8
  __int64 v8; // rdi
  _BYTE *v9; // rcx
  _BYTE *v10; // rdx
  __int64 v11; // rcx
  char result; // al

  v1 = *(_BYTE *)(a1 + 57);
  v3 = *(_DWORD *)(a1 + 52) - 2;
  if ( v3 && ((v4 = v3 - 1) == 0 || v4 == 9 || *(_DWORD *)(a1 + 52) != 13 && ((v1 - 99) & 0xEF) != 0) )
  {
    v5 = *(unsigned __int16 **)(a1 + 24);
    *(_QWORD *)(a1 + 24) = v5 + 4;
    v6 = *(_QWORD *)(a1 + 1112);
    if ( v6 )
    {
      v8 = a1 + 80;
      v7 = *(_QWORD *)(a1 + 1104) >> 1;
    }
    else
    {
      LODWORD(v6) = a1 + 80;
      LODWORD(v7) = 512;
      v8 = a1 + 80;
    }
    if ( (unsigned int)sub_14001B0E0((int)a1 + 72, v6, v7, *v5, *(_QWORD *)(a1 + 8)) )
      *(_BYTE *)(a1 + 56) = 1;
  }
  else
  {
    v9 = *(_BYTE **)(a1 + 24);
    v8 = a1 + 80;
    v10 = *(_BYTE **)(a1 + 1112);
    if ( !v10 )
      v10 = (_BYTE *)(a1 + 80);
    *(_QWORD *)(a1 + 24) = v9 + 8;
    *v10 = *v9;
    *(_DWORD *)(a1 + 72) = 1;
  }
  v11 = *(_QWORD *)(v8 + 1032);
  result = 1;
  if ( !v11 )
    v11 = v8;
  *(_QWORD *)(a1 + 64) = v11;
  return result;
}


// --- Function: sub_140011B90 ---
char __fastcall sub_140011B90(__int64 a1)
{
  _QWORD **v1; // rdx
  _QWORD *v3; // rdi
  __int64 v4; // rax
  int v6; // ecx
  int v7; // ecx
  int v8; // ecx
  int v9; // ecx
  int v10; // ecx
  int v11; // ecx

  v1 = *(_QWORD ***)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v1 + 1;
  v3 = *v1;
  if ( !get_printf_count_output() )
    goto LABEL_2;
  v6 = *(_DWORD *)(a1 + 52);
  if ( v6 > 5 )
  {
    v9 = v6 - 6;
    if ( v9 )
    {
      v10 = v9 - 1;
      if ( v10 )
      {
        v8 = v10 - 2;
        if ( v8 )
          goto LABEL_13;
      }
    }
LABEL_15:
    *v3 = *(int *)(a1 + 32);
    goto LABEL_16;
  }
  if ( v6 == 5 )
    goto LABEL_15;
  if ( !v6 )
    goto LABEL_17;
  v7 = v6 - 1;
  if ( !v7 )
  {
    *(_BYTE *)v3 = *(_BYTE *)(a1 + 32);
    goto LABEL_16;
  }
  v8 = v7 - 1;
  if ( v8 )
  {
LABEL_13:
    v11 = v8 - 1;
    if ( v11 )
    {
      if ( v11 != 1 )
      {
LABEL_2:
        v4 = *(_QWORD *)(a1 + 8);
        *(_BYTE *)(v4 + 48) = 1;
        *(_DWORD *)(v4 + 44) = 22;
        sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
        return 0;
      }
      goto LABEL_15;
    }
LABEL_17:
    *(_DWORD *)v3 = *(_DWORD *)(a1 + 32);
    goto LABEL_16;
  }
  *(_WORD *)v3 = *(_WORD *)(a1 + 32);
LABEL_16:
  *(_BYTE *)(a1 + 56) = 1;
  return 1;
}


// --- Function: sub_140011C48 ---
char __fastcall sub_140011C48(__int64 a1)
{
  const char **v1; // rdx
  const char *v3; // rcx
  int v4; // er8
  int v5; // edx
  char v6; // r9
  int v7; // edx
  int v8; // edx
  int v9; // eax

  v1 = *(const char ***)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v1 + 1;
  v3 = *v1;
  v4 = *(_DWORD *)(a1 + 48);
  v5 = *(_DWORD *)(a1 + 52);
  v6 = *(_BYTE *)(a1 + 57);
  if ( v4 == -1 )
    v4 = 0x7FFFFFFF;
  *(_QWORD *)(a1 + 64) = v3;
  v7 = v5 - 2;
  if ( v7 && ((v8 = v7 - 1) == 0 || v8 == 9 || *(_DWORD *)(a1 + 52) != 13 && ((v6 - 99) & 0xEF) != 0) )
  {
    if ( !v3 )
    {
      v3 = (const char *)L"(null)";
      *(_QWORD *)(a1 + 64) = L"(null)";
    }
    *(_BYTE *)(a1 + 76) = 1;
    v9 = sub_140015C60(v3, v4);
  }
  else
  {
    if ( !v3 )
    {
      v3 = "(null)";
      *(_QWORD *)(a1 + 64) = "(null)";
    }
    v9 = sub_140015AD0(v3, v4);
  }
  *(_DWORD *)(a1 + 72) = v9;
  return 1;
}


// --- Function: sub_140011CF0 ---
__int64 __fastcall sub_140011CF0(__int64 a1)
{
  __int64 v2; // rsi
  __int64 result; // rax

  v2 = sub_14000FA48(a1);
  *(_QWORD *)(a1 + 24) = *(_QWORD *)(v2 + 144);
  *(_QWORD *)(a1 + 32) = *(_QWORD *)(v2 + 136);
  sub_14001A244(v2, a1 + 24, *(_QWORD *)(a1 + 8));
  sub_14001A2B0(v2, a1 + 32, *(_QWORD *)(a1 + 8));
  result = *(unsigned int *)(v2 + 936);
  if ( (result & 2) == 0 )
  {
    result = (unsigned int)result | 2;
    *(_DWORD *)(v2 + 936) = result;
    *(_BYTE *)(a1 + 40) = 2;
  }
  return result;
}


// --- Function: sub_140011D68 ---
char __fastcall sub_140011D68(__int64 a1)
{
  int v1; // eax
  __int64 v2; // rcx
  _BYTE *v3; // r10
  __int64 v4; // r8
  _BYTE *v5; // rdx

  if ( (*(_DWORD *)(a1 + 20) & 0x1000) != 0 )
    return 1;
  v1 = sub_14001B8A4();
  v3 = &unk_14003F2B0;
  v4 = v1;
  if ( (unsigned int)(v1 + 2) <= 1 )
  {
    v5 = &unk_14003F2B0;
  }
  else
  {
    v2 = 9i64 * (v1 & 0x3F);
    v5 = (_BYTE *)(qword_1400418D0[(__int64)v1 >> 6] + 72i64 * (v1 & 0x3F));
  }
  if ( !v5[57] )
  {
    if ( (unsigned int)(v1 + 2) > 1 )
    {
      v4 = v1 & 0x3F;
      v2 = 9 * v4;
      v3 = (_BYTE *)(qword_1400418D0[(__int64)v1 >> 6] + 72 * v4);
    }
    if ( (v3[61] & 1) == 0 )
      return 1;
  }
  *(_DWORD *)sub_140012138(v2, v5, v4, v1) = 22;
  invalid_parameter_noinfo();
  return 0;
}


// --- Function: sub_140011E04 ---
void __fastcall sub_140011E04(FILE **a1, char *a2, int a3, _DWORD *a4, __int64 a5)
{
  char *v6; // r14
  char *v7; // rbp
  __int64 v9; // rbx

  v6 = a2;
  v7 = &a2[a3];
  v9 = *(_QWORD *)(a5 + 44);
  if ( a2 != v7 )
  {
    do
    {
      if ( (HIDWORD((*a1)->_base) & 0x1000) != 0 && !*(_QWORD *)&(*a1)->_cnt || putc_nolock(*v6, *a1) != -1 )
        goto LABEL_10;
      if ( !*(_BYTE *)(a5 + 48) || *(_DWORD *)(a5 + 44) != 42 )
      {
        *a4 = -1;
        break;
      }
      if ( ((HIDWORD((*a1)->_base) & 0x1000) == 0 || *(_QWORD *)&(*a1)->_cnt) && putc_nolock(63, *a1) == -1 )
        *a4 = -1;
      else
LABEL_10:
        ++*a4;
      ++v6;
    }
    while ( v6 != v7 );
  }
  *(_QWORD *)(a5 + 44) = v9;
}


// --- Function: sub_140011ED4 ---
__int64 __fastcall sub_140011ED4(__int64 a1, __int64 a2, __int64 a3, __int128 *a4, __int64 a5)
{
  __int128 v5; // xmm0
  unsigned int v6; // edi
  int v7; // ebx
  int v8; // ebx
  __int64 v10[2]; // [rsp+30h] [rbp-41h] BYREF
  char v11; // [rsp+40h] [rbp-31h]
  __int128 v12; // [rsp+48h] [rbp-29h]
  char v13; // [rsp+58h] [rbp-19h]
  int v14; // [rsp+5Ch] [rbp-15h]
  char v15; // [rsp+60h] [rbp-11h]
  int v16; // [rsp+64h] [rbp-Dh]
  char v17; // [rsp+68h] [rbp-9h]
  __int64 v18; // [rsp+70h] [rbp-1h] BYREF
  __int64 v19; // [rsp+78h] [rbp+7h] BYREF
  __int64 v20[8]; // [rsp+80h] [rbp+Fh] BYREF
  __int64 v21; // [rsp+D0h] [rbp+5Fh] BYREF
  __int64 v22; // [rsp+D8h] [rbp+67h] BYREF
  __int64 v23; // [rsp+E0h] [rbp+6Fh] BYREF
  __int64 v24; // [rsp+E8h] [rbp+77h] BYREF

  v10[0] = 0i64;
  v11 = 0;
  v13 = 0;
  v15 = 0;
  v17 = 0;
  if ( a4 )
  {
    v5 = *a4;
LABEL_5:
    v13 = 1;
    v12 = v5;
    goto LABEL_6;
  }
  if ( !dword_1400417F8 )
  {
    v5 = *(_OWORD *)&off_14003F458;
    goto LABEL_5;
  }
LABEL_6:
  v24 = a5;
  v23 = a3;
  v21 = a2;
  v22 = a1;
  if ( a2 && a3 )
  {
    v18 = a2;
    v20[0] = (__int64)&v21;
    v19 = a2;
    v20[1] = (__int64)v10;
    v20[2] = (__int64)&v22;
    v20[3] = (__int64)&v23;
    v20[4] = (__int64)&v24;
    v6 = __crt_seh_guarded_call<int>::operator()<_lambda_a81aa23bb2c9577c1e55b9d0b57d9de4_,_lambda_9a20e10065b92b5193c3597a66cba9d4_ &,_lambda_cb3a421ff86d8a5f008440ee6b28fa9c_>(
           &a5,
           &v19,
           v20,
           &v18);
  }
  else
  {
    v15 = 1;
    v14 = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, (__int64)v10);
    v6 = -1;
  }
  if ( v13 == 2 )
    *(_DWORD *)(v10[0] + 936) &= ~2u;
  if ( v15 )
  {
    v7 = v14;
    *(_DWORD *)(sub_14000FA48((__int64)v10) + 32) = v7;
  }
  if ( v17 )
  {
    v8 = v16;
    *(_DWORD *)(sub_14000FA48((__int64)v10) + 36) = v8;
  }
  return v6;
}


// --- Function: sub_140011FF8 ---
__int64 __fastcall sub_140011FF8(unsigned int a1)
{
  __int64 result; // rax
  unsigned __int64 v3; // rcx
  unsigned __int64 v4; // r10
  __int64 v5; // rdi
  unsigned __int64 v6; // r8
  bool v7; // zf
  unsigned __int64 v8; // r11
  char *v9; // rax
  bool v10; // cf
  unsigned __int64 v11; // rax

  if ( !a1 )
    goto LABEL_15;
  if ( a1 <= 0xD )
    return dword_140030EB0[2 * a1 - 1];
  if ( a1 > 0x718 )
    goto LABEL_15;
  v3 = 45i64;
  v4 = 0i64;
  v5 = 44i64;
  while ( 1 )
  {
    v6 = v3 >> 1;
    if ( !(v3 >> 1) )
      break;
    v7 = (v3 & 1) == 0;
    v3 = v6 - 1;
    if ( !v7 )
      v3 = v6;
    v8 = v3 + v4;
    v9 = (char *)&dword_140030EB0[2 * v3 + 2 * v4];
    v10 = a1 < *(_DWORD *)v9;
    if ( a1 == *(_DWORD *)v9 )
      goto LABEL_20;
    if ( a1 >= *(_DWORD *)v9 )
    {
      v4 = v8 + 1;
      v3 = v6;
    }
    v11 = v8 - 1;
    if ( !v10 )
      v11 = v5;
    v5 = v11;
    if ( v4 > v11 )
      goto LABEL_15;
  }
  if ( !v3 )
    goto LABEL_15;
  v9 = (char *)&dword_140030EB0[2 * v4];
  if ( a1 != *(_DWORD *)v9 )
    v9 = 0i64;
LABEL_20:
  if ( v9 )
    return *((unsigned int *)v9 + 1);
LABEL_15:
  if ( a1 - 19 <= 0x11 )
    return 13i64;
  result = 22i64;
  if ( a1 - 188 <= 0xE )
    return 8i64;
  return result;
}


// --- Function: sub_1400120C8 ---
_DWORD *__fastcall sub_1400120C8(unsigned int a1)
{
  int v2; // ebx
  __int64 v3; // rdx
  __int64 v4; // rcx
  __int64 v5; // r8
  __int64 v6; // r9
  _DWORD *result; // rax

  *(_DWORD *)sub_140012114() = a1;
  v2 = sub_140011FF8(a1);
  result = (_DWORD *)sub_140012138(v4, v3, v5, v6);
  *result = v2;
  return result;
}


// --- Function: sub_1400120F0 ---
__int64 __fastcall sub_1400120F0(unsigned int a1, __int64 a2)
{
  __int64 result; // rax

  *(_BYTE *)(a2 + 56) = 1;
  *(_DWORD *)(a2 + 52) = a1;
  result = sub_140011FF8(a1);
  *(_DWORD *)(a2 + 44) = result;
  *(_BYTE *)(a2 + 48) = 1;
  return result;
}


// --- Function: sub_140012114 ---
void *sub_140012114()
{
  __int64 v0; // rcx
  void *result; // rax

  v0 = sub_14001A054();
  result = (void *)(v0 + 36);
  if ( !v0 )
    return &unk_14003F1DC;
  return result;
}


// --- Function: sub_140012138 ---
void *sub_140012138()
{
  __int64 v0; // rcx
  void *result; // rax

  v0 = sub_14001A054();
  result = (void *)(v0 + 32);
  if ( !v0 )
    return &unk_14003F1D8;
  return result;
}


// --- Function: sub_14001215C ---
__int64 __fastcall sub_14001215C(__int64 a1, unsigned __int8 **a2, unsigned int a3, char a4)
{
  unsigned __int8 *v4; // r12
  unsigned int v5; // esi
  unsigned __int8 *v9; // rcx
  unsigned int v10; // edi
  unsigned int v11; // er14
  char v12; // bp
  int v13; // eax
  unsigned __int8 *v14; // rcx
  char v15; // dl
  unsigned __int8 *v16; // r8
  int v17; // eax
  int v18; // eax
  unsigned int v19; // er9
  unsigned int v20; // ecx
  unsigned __int8 *v21; // r8
  unsigned int v22; // edx
  bool v23; // cl
  bool v24; // cf
  bool v25; // zf
  unsigned __int8 *v26; // rax
  __int64 result; // rax
  unsigned __int8 *v28; // rax
  unsigned __int8 *v29; // rdx

  v4 = *a2;
  v5 = a3;
  if ( !*a2 )
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    goto LABEL_6;
  }
  if ( a3 && a3 - 2 > 0x22 )
  {
    *(_BYTE *)(a1 + 48) = 1;
    *(_DWORD *)(a1 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a1);
LABEL_6:
    v9 = a2[1];
    if ( v9 )
      *(_QWORD *)v9 = *a2;
    return 0i64;
  }
  v10 = *v4;
  v11 = 0;
  *a2 = v4 + 1;
  if ( !*(_BYTE *)(a1 + 40) )
    sub_140011CF0(a1);
  while ( (unsigned int)sub_140012BD4(v10, 8i64, a1 + 24) )
    v10 = *(*a2)++;
  v12 = a4 | 2;
  if ( (_BYTE)v10 != 45 )
    v12 = a4;
  if ( (((_BYTE)v10 - 43) & 0xFD) == 0 )
    LOBYTE(v10) = *(*a2)++;
  if ( (v5 & 0xFFFFFFEF) == 0 )
  {
    if ( (unsigned __int8)(v10 - 48) > 9u )
    {
      if ( (unsigned __int8)(v10 - 97) > 0x19u )
      {
        if ( (unsigned __int8)(v10 - 65) > 0x19u )
          goto LABEL_31;
        v13 = (char)v10 - 55;
      }
      else
      {
        v13 = (char)v10 - 87;
      }
    }
    else
    {
      v13 = (char)v10 - 48;
    }
    if ( !v13 )
    {
      v14 = *a2;
      v15 = **a2;
      v16 = *a2 + 1;
      *a2 = v16;
      if ( ((v15 - 88) & 0xDF) != 0 )
      {
        *a2 = v14;
        v17 = 8;
        if ( v5 )
          v17 = v5;
        v5 = v17;
        if ( v15 && *v14 != v15 )
        {
          *(_DWORD *)sub_140012138() = 22;
          invalid_parameter_noinfo();
        }
        goto LABEL_35;
      }
      LOBYTE(v10) = *v16;
      *a2 = v16 + 1;
      v18 = 16;
      goto LABEL_32;
    }
LABEL_31:
    v18 = 10;
LABEL_32:
    if ( v5 )
      v18 = v5;
    v5 = v18;
  }
LABEL_35:
  v19 = 0xFFFFFFFF / v5;
  while ( 1 )
  {
    if ( (unsigned __int8)(v10 - 48) > 9u )
    {
      if ( (unsigned __int8)(v10 - 97) > 0x19u )
        v20 = (unsigned __int8)(v10 - 65) > 0x19u ? -1 : (char)v10 - 55;
      else
        v20 = (char)v10 - 87;
    }
    else
    {
      v20 = (char)v10 - 48;
    }
    v21 = *a2;
    if ( v20 >= v5 )
      break;
    LOBYTE(v10) = *v21;
    v22 = v5 * v11 + v20;
    v23 = v22 < v5 * v11;
    v24 = v11 < v19;
    v25 = v11 == v19;
    v11 = v22;
    *a2 = v21 + 1;
    v12 |= (4 * (!v24 && !v25 || v23)) | 8;
  }
  *a2 = v21 - 1;
  if ( (_BYTE)v10 && *(v21 - 1) != (_BYTE)v10 )
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
  }
  if ( (v12 & 8) == 0 )
  {
    v26 = a2[1];
    *a2 = v4;
    if ( v26 )
      *(_QWORD *)v26 = v4;
    return 0i64;
  }
  result = 0x7FFFFFFFi64;
  if ( (v12 & 4) == 0 )
  {
    if ( (v12 & 1) == 0 )
    {
      if ( (v12 & 2) == 0 )
        goto LABEL_58;
      goto LABEL_64;
    }
    if ( (v12 & 2) != 0 )
    {
      if ( v11 > 0x80000000 )
        goto LABEL_56;
LABEL_64:
      v11 = -v11;
      goto LABEL_58;
    }
    if ( v11 <= 0x7FFFFFFF )
      goto LABEL_58;
  }
LABEL_56:
  *(_BYTE *)(a1 + 48) = 1;
  *(_DWORD *)(a1 + 44) = 34;
  if ( (v12 & 1) == 0 )
  {
    v11 = -1;
LABEL_58:
    v28 = a2[1];
    if ( v28 )
      *(_QWORD *)v28 = *a2;
    return v11;
  }
  v29 = a2[1];
  if ( (v12 & 2) != 0 )
  {
    if ( v29 )
      *(_QWORD *)v29 = *a2;
    return 0x80000000i64;
  }
  else if ( v29 )
  {
    *(_QWORD *)v29 = *a2;
  }
  return result;
}


// --- Function: sub_140012438 ---
__int64 __fastcall sub_140012438(__int64 a1, __int16 **a2, unsigned int a3, char a4)
{
  __int16 *v4; // r12
  unsigned int v6; // er15
  __int16 *v8; // rcx
  unsigned __int16 v9; // bx
  unsigned int v10; // ebp
  char v11; // al
  char v12; // si
  int v13; // ecx
  int v14; // eax
  int v15; // ecx
  unsigned int v16; // eax
  __int16 *v17; // rcx
  __int16 v18; // dx
  __int16 *v19; // r8
  int v20; // eax
  int v21; // eax
  unsigned int v22; // er9
  unsigned int v23; // ecx
  int v24; // eax
  int v25; // ecx
  __int16 *v26; // r8
  unsigned int v27; // edx
  bool v28; // cl
  bool v29; // cf
  bool v30; // zf
  __int16 *v31; // rax
  __int64 result; // rax
  __int16 *v33; // rdx
  __int16 *v34; // rdx
  __int16 *v35; // [rsp+90h] [rbp-48h]

  v4 = *a2;
  v6 = a3;
  v35 = *a2;
  if ( !*a2 )
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    goto LABEL_6;
  }
  if ( a3 && a3 - 2 > 0x22 )
  {
    *(_BYTE *)(a1 + 48) = 1;
    *(_DWORD *)(a1 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a1);
LABEL_6:
    v8 = a2[1];
    if ( v8 )
      *(_QWORD *)v8 = *a2;
    return 0i64;
  }
  v9 = *v4;
  *a2 = v4 + 1;
  v10 = 0;
  if ( !*(_BYTE *)(a1 + 40) )
    sub_140011CF0(a1);
  while ( (unsigned int)sub_14001BA38(v9, 8i64) )
    v9 = *(*a2)++;
  v11 = a4;
  v12 = a4 | 2;
  if ( v9 != 45 )
    v12 = v11;
  if ( ((v9 - 43) & 0xFFFD) == 0 )
    v9 = *(*a2)++;
  v13 = 48;
  if ( (v6 & 0xFFFFFFEF) != 0 )
    goto LABEL_79;
  if ( v9 >= 0x30u )
  {
    if ( v9 < 0x3Au )
    {
LABEL_19:
      v14 = v9 - v13;
      goto LABEL_60;
    }
    if ( v9 >= 0xFF10u )
    {
      if ( v9 < 0xFF1Au )
      {
        v14 = v9 - 65296;
LABEL_60:
        if ( v14 != -1 )
          goto LABEL_66;
      }
    }
    else if ( v9 >= 0x660u )
    {
      if ( v9 < 0x66Au )
      {
        v14 = v9 - 1632;
        goto LABEL_60;
      }
      if ( v9 >= 0x6F0u )
      {
        if ( v9 < 0x6FAu )
        {
          v14 = v9 - 1776;
          goto LABEL_60;
        }
        if ( v9 >= 0x966u )
        {
          if ( v9 < 0x970u )
          {
            v14 = v9 - 2406;
            goto LABEL_60;
          }
          if ( v9 >= 0x9E6u )
          {
            if ( v9 < 0x9F0u )
            {
              v14 = v9 - 2534;
              goto LABEL_60;
            }
            if ( v9 >= 0xA66u )
            {
              if ( v9 < 0xA70u )
              {
                v14 = v9 - 2662;
                goto LABEL_60;
              }
              v13 = 2790;
              if ( v9 >= 0xAE6u )
              {
                if ( v9 < 0xAF0u )
                  goto LABEL_19;
                v13 = 2918;
                if ( v9 >= 0xB66u )
                {
                  if ( v9 < 0xB70u )
                    goto LABEL_19;
                  v13 = 3174;
                  if ( v9 >= 0xC66u )
                  {
                    if ( v9 < 0xC70u )
                      goto LABEL_19;
                    v13 = 3302;
                    if ( v9 >= 0xCE6u )
                    {
                      if ( v9 < 0xCF0u )
                        goto LABEL_19;
                      v13 = 3430;
                      if ( v9 >= 0xD66u )
                      {
                        if ( v9 < 0xD70u )
                          goto LABEL_19;
                        v13 = 3664;
                        if ( v9 >= 0xE50u )
                        {
                          if ( v9 < 0xE5Au )
                            goto LABEL_19;
                          v13 = 3792;
                          if ( v9 >= 0xED0u )
                          {
                            if ( v9 < 0xEDAu )
                              goto LABEL_19;
                            v13 = 3872;
                            if ( v9 >= 0xF20u )
                            {
                              if ( v9 < 0xF2Au )
                                goto LABEL_19;
                              v13 = 4160;
                              if ( v9 >= 0x1040u )
                              {
                                if ( v9 < 0x104Au )
                                  goto LABEL_19;
                                v13 = 6112;
                                if ( v9 >= 0x17E0u )
                                {
                                  if ( v9 < 0x17EAu )
                                    goto LABEL_19;
                                  v13 = 6160;
                                  if ( (unsigned __int16)(v9 - 6160) <= 9u )
                                    goto LABEL_19;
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
          }
        }
      }
    }
  }
  v15 = v9;
  v16 = v9 - 97;
  if ( (unsigned int)v9 - 65 > 0x19 && v16 > 0x19 )
    goto LABEL_75;
  if ( v16 <= 0x19 )
    v15 = v9 - 32;
  v14 = v15 - 55;
LABEL_66:
  if ( v14 )
  {
LABEL_75:
    v21 = 10;
    goto LABEL_76;
  }
  v17 = *a2;
  v18 = **a2;
  v19 = *a2 + 1;
  *a2 = v19;
  if ( ((v18 - 88) & 0xFFDF) == 0 )
  {
    v9 = *v19;
    *a2 = v19 + 1;
    v21 = 16;
LABEL_76:
    if ( v6 )
      v21 = v6;
    v6 = v21;
    goto LABEL_79;
  }
  *a2 = v17;
  v20 = 8;
  if ( v6 )
    v20 = v6;
  v6 = v20;
  if ( v18 && *v17 != v18 )
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
  }
LABEL_79:
  v22 = 0xFFFFFFFF / v6;
  while ( 1 )
  {
    if ( v9 >= 0x30u )
    {
      if ( v9 < 0x3Au )
      {
        v23 = v9 - 48;
        goto LABEL_121;
      }
      if ( v9 >= 0xFF10u )
      {
        if ( v9 < 0xFF1Au )
        {
          v23 = v9 - 65296;
LABEL_121:
          if ( v23 != -1 )
            goto LABEL_130;
        }
      }
      else if ( v9 >= 0x660u )
      {
        if ( v9 < 0x66Au )
        {
          v23 = v9 - 1632;
          goto LABEL_121;
        }
        if ( v9 >= 0x6F0u )
        {
          if ( v9 < 0x6FAu )
          {
            v23 = v9 - 1776;
            goto LABEL_121;
          }
          v24 = 2406;
          if ( v9 >= 0x966u )
          {
            if ( v9 < 0x970u )
              goto LABEL_92;
            v24 = 2534;
            if ( v9 >= 0x9E6u )
            {
              if ( v9 < 0x9F0u )
                goto LABEL_92;
              v24 = 2662;
              if ( v9 >= 0xA66u )
              {
                if ( v9 < 0xA70u )
                  goto LABEL_92;
                v24 = 2790;
                if ( v9 >= 0xAE6u )
                {
                  if ( v9 < 0xAF0u )
                    goto LABEL_92;
                  v24 = 2918;
                  if ( v9 >= 0xB66u )
                  {
                    if ( v9 < 0xB70u )
                      goto LABEL_92;
                    v24 = 3174;
                    if ( v9 >= 0xC66u )
                    {
                      if ( v9 < 0xC70u )
                        goto LABEL_92;
                      v24 = 3302;
                      if ( v9 >= 0xCE6u )
                      {
                        if ( v9 < 0xCF0u )
                          goto LABEL_92;
                        v24 = 3430;
                        if ( v9 >= 0xD66u )
                        {
                          if ( v9 < 0xD70u )
                            goto LABEL_92;
                          v24 = 3664;
                          if ( v9 >= 0xE50u )
                          {
                            if ( v9 < 0xE5Au )
                              goto LABEL_92;
                            v24 = 3792;
                            if ( v9 >= 0xED0u )
                            {
                              if ( v9 < 0xEDAu )
                                goto LABEL_92;
                              v24 = 3872;
                              if ( v9 >= 0xF20u )
                              {
                                if ( v9 < 0xF2Au )
                                  goto LABEL_92;
                                v24 = 4160;
                                if ( v9 >= 0x1040u )
                                {
                                  if ( v9 < 0x104Au )
                                    goto LABEL_92;
                                  v24 = 6112;
                                  if ( v9 >= 0x17E0u )
                                  {
                                    if ( v9 < 0x17EAu )
                                    {
LABEL_92:
                                      v23 = v9 - v24;
                                      goto LABEL_121;
                                    }
                                    if ( (unsigned __int16)(v9 - 6160) <= 9u )
                                    {
                                      v23 = v9 - 6160;
                                      goto LABEL_121;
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
              }
            }
          }
        }
      }
    }
    if ( ((v25 = v9, v9 < 0x41u) || v9 > 0x5Au) && (v9 < 0x61u || v9 > 0x7Au) )
    {
      v23 = -1;
    }
    else
    {
      if ( (unsigned __int16)(v9 - 97) <= 0x19u )
        v25 = v9 - 32;
      v23 = v25 - 55;
    }
LABEL_130:
    v26 = *a2;
    if ( v23 >= v6 )
      break;
    v9 = *v26;
    v27 = v6 * v10 + v23;
    v28 = v27 < v6 * v10;
    v29 = v10 < v22;
    v30 = v10 == v22;
    v10 = v27;
    *a2 = v26 + 1;
    v12 |= (4 * (!v29 && !v30 || v28)) | 8;
  }
  *a2 = v26 - 1;
  if ( v9 && *(v26 - 1) != v9 )
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
  }
  if ( (v12 & 8) != 0 )
  {
    result = 0x7FFFFFFFi64;
    if ( (v12 & 4) != 0 )
      goto LABEL_143;
    if ( (v12 & 1) != 0 )
    {
      if ( (v12 & 2) == 0 )
      {
        if ( v10 <= 0x7FFFFFFF )
          goto LABEL_145;
        goto LABEL_143;
      }
      if ( v10 > 0x80000000 )
      {
LABEL_143:
        *(_BYTE *)(a1 + 48) = 1;
        *(_DWORD *)(a1 + 44) = 34;
        if ( (v12 & 1) != 0 )
        {
          v34 = a2[1];
          if ( (v12 & 2) != 0 )
          {
            if ( v34 )
              *(_QWORD *)v34 = *a2;
            return 0x80000000i64;
          }
          else if ( v34 )
          {
            *(_QWORD *)v34 = *a2;
          }
          return result;
        }
        v10 = -1;
LABEL_145:
        v33 = a2[1];
        if ( v33 )
          *(_QWORD *)v33 = *a2;
        return v10;
      }
    }
    else if ( (v12 & 2) == 0 )
    {
      goto LABEL_145;
    }
    v10 = -v10;
    goto LABEL_145;
  }
  v31 = a2[1];
  *a2 = v35;
  if ( v31 )
    *(_QWORD *)v31 = v35;
  return 0i64;
}


// --- Function: sub_140012BD4 ---
__int64 __fastcall sub_140012BD4(unsigned int a1, __int16 a2, __int64 *a3)
{
  __int64 v3; // rdi
  unsigned int v4; // ebx
  unsigned int v6; // ebp
  const unsigned __int16 *v7; // rax
  __int64 v9; // rax

  v3 = (int)a1;
  v4 = 0;
  v6 = a1 + 1;
  if ( a3 )
  {
    v9 = *a3;
    if ( v6 > 0x100 )
    {
      if ( *(int *)(v9 + 8) <= 1 )
        return 0i64;
      else
        return sub_14001BAA4(a1);
    }
    else
    {
      return (unsigned __int16)(a2 & *(_WORD *)(*(_QWORD *)v9 + 2i64 * (int)a1));
    }
  }
  else
  {
    v7 = _pctype_func();
    if ( v6 <= 0x100 )
      return (unsigned __int16)(a2 & v7[v3]);
    return v4;
  }
}


// --- Function: sub_140012C4C ---
__int64 __fastcall sub_140012C4C(unsigned __int8 *a1, unsigned __int8 *a2, unsigned int a3)
{
  unsigned int v3; // edi
  int v4; // ebx
  int v5; // ebx
  unsigned __int8 *v7[2]; // [rsp+20h] [rbp-50h] BYREF
  __int64 v8[2]; // [rsp+30h] [rbp-40h] BYREF
  char v9; // [rsp+40h] [rbp-30h]
  __int128 v10; // [rsp+48h] [rbp-28h]
  char v11; // [rsp+58h] [rbp-18h]
  int v12; // [rsp+5Ch] [rbp-14h]
  char v13; // [rsp+60h] [rbp-10h]
  int v14; // [rsp+64h] [rbp-Ch]
  char v15; // [rsp+68h] [rbp-8h]

  v8[0] = 0i64;
  v9 = 0;
  v11 = 0;
  v13 = 0;
  v15 = 0;
  if ( !dword_1400417F8 )
  {
    v11 = 1;
    v10 = *(_OWORD *)&off_14003F458;
  }
  v7[0] = a1;
  v7[1] = a2;
  if ( a2 )
    *(_QWORD *)a2 = a1;
  v3 = sub_14001215C((__int64)v8, v7, a3, 1);
  if ( v11 == 2 )
    *(_DWORD *)(v8[0] + 936) &= ~2u;
  if ( v13 )
  {
    v4 = v12;
    *(_DWORD *)(sub_14000FA48((__int64)v8) + 32) = v4;
  }
  if ( v15 )
  {
    v5 = v14;
    *(_DWORD *)(sub_14000FA48((__int64)v8) + 36) = v5;
  }
  return v3;
}


// --- Function: sub_140012D00 ---
// attributes: thunk
__int64 __fastcall sub_140012D00(LPVOID lpMem)
{
  return sub_140018D90(lpMem);
}


// --- Function: j__malloc_base ---
// attributes: thunk
void *__cdecl j__malloc_base(size_t Size)
{
  return malloc_base(Size);
}


// --- Function: sub_140012E3C ---
char *__fastcall sub_140012E3C(int **a1)
{
  __int64 v2; // rsi
  int v3; // er14
  wchar_t *v4; // r14
  int v5; // eax
  wchar_t *v6; // rax
  wchar_t *v7; // rcx
  wchar_t *v8; // rbx
  char *result; // rax
  int v10; // eax
  __int64 v11; // r13
  __int64 v12; // rcx
  int v13; // eax
  _DWORD *v14; // rax
  wchar_t *v15; // rsi
  char *v16; // r15
  int v17; // eax
  __int64 v18; // rbx
  volatile signed __int32 *v19; // rdx
  volatile signed __int32 *v20; // rdx
  __int64 v21[2]; // [rsp+30h] [rbp-10h] BYREF
  size_t Count; // [rsp+70h] [rbp+30h] BYREF
  __int64 v23; // [rsp+78h] [rbp+38h] BYREF

  v2 = *(_QWORD *)a1[1];
  v3 = **a1;
  if ( v2 )
  {
    Count = 0i64;
    v5 = sub_14001BEC4((unsigned int)&Count, 0, 0, v2, 0x7FFFFFFFi64);
    if ( v5 != 22 && v5 != 34 )
    {
      v6 = (wchar_t *)calloc_base(Count, 2ui64);
      v7 = 0i64;
      v8 = v6;
      if ( !v6 )
      {
LABEL_6:
        sub_140018D90(v7);
        return 0i64;
      }
      v10 = sub_14001BEC4(0, (_DWORD)v6, Count, v2, -1i64);
      if ( !v10 )
      {
        v4 = wsetlocale(v3, v8);
        sub_140018D90(v8);
        goto LABEL_13;
      }
      if ( v10 != 22 && v10 != 34 )
      {
        v7 = v8;
        goto LABEL_6;
      }
    }
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  v4 = wsetlocale(v3, 0i64);
LABEL_13:
  if ( !v4 )
    return 0i64;
  v11 = sub_140019FF4();
  v21[0] = *(_QWORD *)(v11 + 144);
  v12 = *(_QWORD *)(v11 + 136);
  v23 = 0i64;
  v21[1] = v12;
  v13 = sub_14001C3C0((unsigned int)&v23, 0, 0, (_DWORD)v4, 0i64, (__int64)v21);
  if ( v13 )
  {
    if ( v13 != 22 && v13 != 34 )
      return 0i64;
LABEL_32:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  v14 = malloc_base(v23 + 4);
  v15 = (wchar_t *)v14;
  if ( !v14 )
    return 0i64;
  v16 = (char *)(v14 + 1);
  v17 = sub_14001C3C0(0, (int)v14 + 4, v23, (_DWORD)v4, -1i64, (__int64)v21);
  if ( v17 )
  {
    if ( v17 == 22 || v17 == 34 )
      goto LABEL_32;
    v7 = v15;
    goto LABEL_6;
  }
  v18 = v21[0];
  v19 = *(volatile signed __int32 **)(32i64 * **a1 + v21[0] + 48);
  if ( v19 && _InterlockedExchangeAdd(v19, 0xFFFFFFFF) == 1 )
  {
    sub_140018D90(*(LPVOID *)(32i64 * **a1 + v18 + 48));
    *(_QWORD *)(32i64 * **a1 + v18 + 48) = 0i64;
  }
  if ( (*(_DWORD *)(v11 + 936) & dword_14003F470) == 0 )
  {
    v20 = *(volatile signed __int32 **)(32i64 * **a1 + v18 + 48);
    if ( v20 )
    {
      if ( _InterlockedExchangeAdd(v20, 0xFFFFFFFF) == 1 )
      {
        sub_140018D90(*(LPVOID *)(32i64 * **a1 + v18 + 48));
        *(_QWORD *)(32i64 * **a1 + v18 + 48) = 0i64;
      }
    }
  }
  result = v16;
  *(_DWORD *)v15 = *(_DWORD *)(v18 + 16);
  *(_QWORD *)(32i64 * **a1 + v18 + 48) = v15;
  *(_QWORD *)(32 * (**a1 + 1i64) + v18) = v16;
  return result;
}


// --- Function: sub_140013128 ---
__int64 __fastcall sub_140013128(FILE *Stream, __int64 a2)
{
  unsigned int v5; // edi

  if ( !Stream )
  {
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a2);
    return 0xFFFFFFFFi64;
  }
  if ( (HIDWORD(Stream->_base) & 0x1000) != 0 )
  {
    __acrt_stdio_free_stream();
    return 0xFFFFFFFFi64;
  }
  lock_file(Stream);
  v5 = sub_1400131A4(Stream, a2);
  unlock_file(Stream);
  return v5;
}


// --- Function: sub_1400131A4 ---
__int64 __fastcall sub_1400131A4(__int64 a1, __int64 a2)
{
  unsigned int v5; // esi
  unsigned int v6; // eax
  void *v7; // rcx

  if ( a1 )
  {
    v5 = -1;
    if ( (*(_DWORD *)(a1 + 20) & 0x2000) != 0 )
    {
      v5 = sub_140013504();
      sub_1400198FC(a1);
      v6 = sub_14001B8A4(a1);
      if ( (int)sub_14001C4F0(v6, a2) >= 0 )
      {
        v7 = *(void **)(a1 + 40);
        if ( v7 )
        {
          sub_140018D90(v7);
          *(_QWORD *)(a1 + 40) = 0i64;
        }
      }
      else
      {
        v5 = -1;
      }
    }
    __acrt_stdio_free_stream(a1);
    return v5;
  }
  else
  {
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a2);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_14001324C ---
__int64 __fastcall sub_14001324C(FILE *a1)
{
  unsigned int v1; // edi
  int v2; // ebx
  int v3; // ebx
  __int64 v5[2]; // [rsp+20h] [rbp-40h] BYREF
  char v6; // [rsp+30h] [rbp-30h]
  __int128 v7; // [rsp+38h] [rbp-28h]
  char v8; // [rsp+48h] [rbp-18h]
  int v9; // [rsp+4Ch] [rbp-14h]
  char v10; // [rsp+50h] [rbp-10h]
  int v11; // [rsp+54h] [rbp-Ch]
  char v12; // [rsp+58h] [rbp-8h]

  v5[0] = 0i64;
  v6 = 0;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  if ( !dword_1400417F8 )
  {
    v8 = 1;
    v7 = *(_OWORD *)&off_14003F458;
  }
  v1 = sub_140013128(a1, (__int64)v5);
  if ( v8 == 2 )
    *(_DWORD *)(v5[0] + 936) &= ~2u;
  if ( v10 )
  {
    v2 = v9;
    *(_DWORD *)(sub_14000FA48((__int64)v5) + 32) = v2;
  }
  if ( v12 )
  {
    v3 = v11;
    *(_DWORD *)(sub_14000FA48((__int64)v5) + 36) = v3;
  }
  return v1;
}


// --- Function: sub_1400132E4 ---
void __fastcall sub_1400132E4(__int64 a1, FILE **a2, __int64 **a3, FILE **a4)
{
  __int64 *v6; // rdx
  __int64 v7; // rcx
  int v8; // ecx

  lock_file(*a2);
  v6 = a3[1];
  v7 = **a3;
  if ( v7 )
  {
    v8 = *(_DWORD *)(v7 + 20);
    if ( (v8 & 0x2000) != 0 )
    {
      if ( (v8 & 3) == 2 && (v8 & 0xC0) != 0 || (v8 & 0x800) != 0 )
      {
        if ( *(_BYTE *)a3[2] || (*(_DWORD *)(**a3 + 20) & 2) != 0 )
        {
          if ( (unsigned int)sub_140013590(**a3, v6) == -1 )
            *(_DWORD *)a3[3] = -1;
          else
            ++*(_DWORD *)a3[1];
        }
      }
      else
      {
        ++*(_DWORD *)v6;
      }
    }
  }
  unlock_file(*a4);
}


// --- Function: sub_140013380 ---
__int64 __fastcall sub_140013380(__int64 a1, unsigned int *a2, __int64 **a3, unsigned int *a4)
{
  FILE *v6; // rbx
  FILE *v7; // r14
  FILE *ptr; // rcx
  int base_high; // ecx
  __int64 *v10; // rdx
  __int64 *v11; // rcx
  __int64 *v12; // rax
  FILE *v14; // [rsp+20h] [rbp-58h] BYREF
  FILE *v15; // [rsp+28h] [rbp-50h] BYREF
  FILE *v16[2]; // [rsp+30h] [rbp-48h] BYREF
  __int64 *v17[7]; // [rsp+40h] [rbp-38h] BYREF
  char v18; // [rsp+88h] [rbp+10h] BYREF
  unsigned int *v19; // [rsp+98h] [rbp+20h]

  v19 = a4;
  _vcrt_lock(*a2);
  v6 = (FILE *)qword_1400413B0;
  v7 = (FILE *)((char *)qword_1400413B0 + 8 * dword_1400413A8);
  while ( 1 )
  {
    v16[1] = v6;
    if ( v6 == v7 )
      break;
    ptr = (FILE *)v6->_ptr;
    v14 = ptr;
    if ( ptr )
    {
      base_high = HIDWORD(ptr->_base);
      if ( (base_high & 0x2000) != 0 )
      {
        if ( (base_high & 3) == 2 && (base_high & 0xC0) != 0 || (base_high & 0x800) != 0 )
        {
          v10 = a3[2];
          v11 = a3[1];
          v12 = *a3;
          v17[0] = (__int64 *)&v14;
          v17[1] = v12;
          v17[2] = v11;
          v17[3] = v10;
          v15 = v14;
          v16[0] = v14;
          sub_1400132E4((__int64)&v18, v16, v17, &v15);
        }
        else
        {
          ++*(_DWORD *)*a3;
        }
      }
    }
    v6 = (FILE *)((char *)v6 + 8);
  }
  return _vcrt_unlock(*a4);
}


// --- Function: sub_140013464 ---
__int64 __fastcall sub_140013464(__int64 a1, FILE **a2, _QWORD **a3, FILE **a4)
{
  __int64 v6; // rdx

  lock_file(*a2);
  LODWORD(a3) = sub_140013590(**a3, v6);
  unlock_file(*a4);
  return (unsigned int)a3;
}


// --- Function: sub_140013504 ---
__int64 __fastcall sub_140013504(__int64 a1, __int64 a2)
{
  int v4; // ecx
  int v5; // edi
  __int64 v6; // rsi
  unsigned int v7; // eax

  v4 = *(_DWORD *)(a1 + 20);
  if ( (v4 & 3) == 2 && (v4 & 0xC0) != 0 )
  {
    v5 = *(_DWORD *)a1 - *(_DWORD *)(a1 + 8);
    *(_DWORD *)(a1 + 16) = 0;
    v6 = *(_QWORD *)(a1 + 8);
    *(_QWORD *)a1 = v6;
    if ( v5 > 0 )
    {
      v7 = sub_14001B8A4(a1);
      if ( v5 != (unsigned int)sub_14001CFEC(v7, v6, (unsigned int)v5, a2) )
      {
        _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x10u);
        return 0xFFFFFFFFi64;
      }
      if ( (*(_DWORD *)(a1 + 20) & 4) != 0 )
        _InterlockedAnd((volatile signed __int32 *)(a1 + 20), 0xFFFFFFFD);
    }
  }
  return 0i64;
}


// --- Function: sub_140013590 ---
__int64 __fastcall sub_140013590(__int64 a1)
{
  unsigned int v2; // edi
  int v3; // eax
  int v4; // ebx
  int v5; // ebx
  __int64 v7[2]; // [rsp+20h] [rbp-40h] BYREF
  char v8; // [rsp+30h] [rbp-30h]
  __int128 v9; // [rsp+38h] [rbp-28h]
  char v10; // [rsp+48h] [rbp-18h]
  int v11; // [rsp+4Ch] [rbp-14h]
  char v12; // [rsp+50h] [rbp-10h]
  int v13; // [rsp+54h] [rbp-Ch]
  char v14; // [rsp+58h] [rbp-8h]

  v7[0] = 0i64;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  v14 = 0;
  if ( !dword_1400417F8 )
  {
    v10 = 1;
    v9 = *(_OWORD *)&off_14003F458;
  }
  if ( a1 )
  {
    if ( (unsigned int)sub_140013504(a1, (__int64)v7)
      || (*(_DWORD *)(a1 + 20) & 0x800) != 0 && (v3 = sub_14001B8A4(a1), commit(v3)) )
    {
      v2 = -1;
    }
    else
    {
      v2 = 0;
    }
  }
  else
  {
    v2 = common_flush_all(0);
  }
  if ( v10 == 2 )
    *(_DWORD *)(v7[0] + 936) &= ~2u;
  if ( v12 )
  {
    v4 = v11;
    *(_DWORD *)(sub_14000FA48((__int64)v7) + 32) = v4;
  }
  if ( v14 )
  {
    v5 = v13;
    *(_DWORD *)(sub_14000FA48((__int64)v7) + 36) = v5;
  }
  return v2;
}


// --- Function: sub_14001366C ---
__int64 __fastcall sub_14001366C(FILE *a1)
{
  int base_high; // edx
  FILE *v3; // [rsp+20h] [rbp-18h] BYREF
  char v4; // [rsp+40h] [rbp+8h] BYREF
  FILE *v5; // [rsp+48h] [rbp+10h] BYREF
  FILE *v6; // [rsp+50h] [rbp+18h] BYREF
  FILE **v7; // [rsp+58h] [rbp+20h] BYREF

  v5 = a1;
  if ( !a1 )
    return common_flush_all(0);
  base_high = HIDWORD(a1->_base);
  if ( ((base_high & 3) != 2 || (base_high & 0xC0) == 0) && (base_high & 0x800) == 0 )
    return 0i64;
  v7 = &v5;
  v6 = v5;
  v3 = v5;
  return sub_140013464((__int64)&v4, &v3, &v7, &v6);
}


// --- Function: sub_140013718 ---
__int64 __fastcall sub_140013718(FILE *Stream)
{
  int v3; // edi
  int v4; // eax
  _BYTE *v5; // r9
  _BYTE *v6; // rcx
  unsigned int v7; // edi
  __int64 v8; // [rsp+0h] [rbp-38h] BYREF
  __int64 *v9; // [rsp+20h] [rbp-18h]

  v9 = &v8;
  if ( Stream )
  {
    lock_file(Stream);
    v3 = 1;
    if ( (HIDWORD(Stream->_base) & 0x1000) == 0 )
    {
      v4 = sub_14001B8A4(Stream);
      if ( (unsigned int)(v4 + 2) <= 1 )
      {
        v6 = &unk_14003F2B0;
        v5 = &unk_14003F2B0;
      }
      else
      {
        v5 = (_BYTE *)(qword_1400418D0[(__int64)v4 >> 6] + 72i64 * (v4 & 0x3F));
        v6 = &unk_14003F2B0;
      }
      if ( v5[57] )
        goto LABEL_11;
      if ( (unsigned int)(v4 + 2) > 1 )
        v6 = (_BYTE *)(qword_1400418D0[(__int64)v4 >> 6] + 72i64 * (v4 & 0x3F));
      if ( (v6[61] & 1) != 0 )
LABEL_11:
        v3 = 0;
    }
    if ( v3 )
    {
      v7 = fgetc_nolock(Stream);
      unlock_file(Stream);
      return v7;
    }
    else
    {
      *(_DWORD *)sub_140012138() = 22;
      invalid_parameter_noinfo();
      local_unwind(v9, &loc_14001380A);
      return 0xFFFFFFFFi64;
    }
  }
  else
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_140013878 ---
__int64 __fastcall sub_140013878(unsigned int a1, __int64 a2, __int64 a3)
{
  int v7; // eax
  _BYTE *v8; // r9
  _BYTE *v9; // rcx
  int v10; // eax
  unsigned int v12; // edi
  __int64 v13; // [rsp+0h] [rbp-48h] BYREF
  __int64 *v14; // [rsp+30h] [rbp-18h]

  v14 = &v13;
  if ( a2 )
  {
    lock_file((FILE *)a2);
    if ( (*(_DWORD *)(a2 + 20) & 0x1000) != 0 )
      goto LABEL_12;
    v7 = sub_14001B8A4(a2);
    if ( (unsigned int)(v7 + 2) <= 1 )
    {
      v9 = &unk_14003F2B0;
      v8 = &unk_14003F2B0;
    }
    else
    {
      v8 = (_BYTE *)(qword_1400418D0[(__int64)v7 >> 6] + 72i64 * (v7 & 0x3F));
      v9 = &unk_14003F2B0;
    }
    if ( v8[57] )
      goto LABEL_11;
    if ( (unsigned int)(v7 + 2) > 1 )
      v9 = (_BYTE *)(qword_1400418D0[(__int64)v7 >> 6] + 72i64 * (v7 & 0x3F));
    if ( (v9[61] & 1) != 0 )
LABEL_11:
      v10 = 0;
    else
LABEL_12:
      v10 = 1;
    if ( v10 )
    {
      if ( --*(_DWORD *)(a2 + 16) < 0 )
      {
        v12 = sub_14001DCC4(a1, a2, a3);
      }
      else
      {
        *(_BYTE *)(*(_QWORD *)a2)++ = a1;
        v12 = (unsigned __int8)a1;
      }
      unlock_file((FILE *)a2);
      return v12;
    }
    else
    {
      *(_BYTE *)(a3 + 48) = 1;
      *(_DWORD *)(a3 + 44) = 22;
      sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a3);
      local_unwind(v14, &loc_1400139A1);
      return 0xFFFFFFFFi64;
    }
  }
  else
  {
    *(_BYTE *)(a3 + 48) = 1;
    *(_DWORD *)(a3 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a3);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_1400139F4 ---
__int64 __fastcall sub_1400139F4(unsigned int a1, __int64 a2)
{
  unsigned int v2; // edi
  int v3; // ebx
  int v4; // ebx
  __int64 v6[2]; // [rsp+20h] [rbp-40h] BYREF
  char v7; // [rsp+30h] [rbp-30h]
  __int128 v8; // [rsp+38h] [rbp-28h]
  char v9; // [rsp+48h] [rbp-18h]
  int v10; // [rsp+4Ch] [rbp-14h]
  char v11; // [rsp+50h] [rbp-10h]
  int v12; // [rsp+54h] [rbp-Ch]
  char v13; // [rsp+58h] [rbp-8h]

  v6[0] = 0i64;
  v7 = 0;
  v9 = 0;
  v11 = 0;
  v13 = 0;
  if ( !dword_1400417F8 )
  {
    v9 = 1;
    v8 = *(_OWORD *)&off_14003F458;
  }
  v2 = sub_140013878(a1, a2, (__int64)v6);
  if ( v9 == 2 )
    *(_DWORD *)(v6[0] + 936) &= ~2u;
  if ( v11 )
  {
    v3 = v10;
    *(_DWORD *)(sub_14000FA48((__int64)v6) + 32) = v3;
  }
  if ( v13 )
  {
    v4 = v12;
    *(_DWORD *)(sub_14000FA48((__int64)v6) + 36) = v4;
  }
  return v2;
}


// --- Function: sub_140013A8C ---
unsigned __int64 __fastcall sub_140013A8C(
        _BYTE *a1,
        unsigned __int64 a2,
        unsigned __int64 a3,
        unsigned __int64 a4,
        __int64 *a5)
{
  unsigned int v10; // er8
  unsigned __int64 v11; // rdi
  unsigned __int64 v12; // rcx
  _BYTE *v13; // r13
  unsigned __int64 v14; // rbp
  unsigned __int64 v15; // r14
  __int64 v16; // rdx
  __int64 v17; // rax
  unsigned int v18; // er14
  __int64 v19; // rax
  unsigned int v20; // eax
  int v21; // eax
  unsigned __int64 v22; // [rsp+70h] [rbp+18h]
  unsigned __int64 v23; // [rsp+78h] [rbp+20h]
  unsigned int v24; // [rsp+80h] [rbp+28h]

  v23 = a4;
  if ( !a3 || !a4 )
    return 0i64;
  if ( !a1 )
    goto LABEL_4;
  if ( !a5 || a4 > 0xFFFFFFFFFFFFFFFFui64 / a3 )
  {
    if ( a2 != -1i64 )
    {
      sub_140029E10(a1, 0i64, a2);
      a4 = v23;
    }
    if ( !a5 || a4 > 0xFFFFFFFFFFFFFFFFui64 / a3 )
    {
LABEL_4:
      *(_DWORD *)sub_140012138() = 22;
      goto LABEL_5;
    }
  }
  if ( (*((_DWORD *)a5 + 5) & 0x4C0) != 0 )
    v10 = *((_DWORD *)a5 + 8);
  else
    v10 = 4096;
  v24 = v10;
  v11 = a4 * a3;
  v12 = a2;
  v13 = a1;
  v22 = a2;
  v14 = a4 * a3;
  if ( !(a4 * a3) )
    return a4;
  while ( (*((_DWORD *)a5 + 5) & 0x4C0) != 0 )
  {
    v15 = *((int *)a5 + 4);
    if ( !(_DWORD)v15 )
      break;
    if ( (v15 & 0x80000000) != 0i64 )
      goto LABEL_50;
    if ( v14 < v15 )
      LODWORD(v15) = v14;
    if ( (unsigned int)v15 > v12 )
      goto LABEL_47;
    v16 = *a5;
    if ( !(_DWORD)v15 )
      goto LABEL_30;
    if ( !v13 )
      goto LABEL_28;
    if ( !v16 )
    {
      sub_140029E10(v13, 0i64, v12);
LABEL_28:
      *(_DWORD *)sub_140012138() = 22;
      invalid_parameter_noinfo();
      goto LABEL_29;
    }
    sub_140029770(v13, v16, (unsigned int)v15);
LABEL_29:
    v12 = v22;
LABEL_30:
    *((_DWORD *)a5 + 4) -= v15;
    v14 -= (unsigned int)v15;
    *a5 += (unsigned int)v15;
    v13 += (unsigned int)v15;
    v17 = (unsigned int)v15;
LABEL_31:
    v10 = v24;
    v12 -= v17;
LABEL_44:
    v22 = v12;
    if ( !v14 )
      return v23;
  }
  if ( v14 >= v10 )
  {
    v18 = v14;
    if ( v14 > 0x7FFFFFFF )
      v18 = 0x7FFFFFFF;
    if ( v10 )
      v18 -= v18 % v10;
    if ( v18 > v12 )
      goto LABEL_47;
    v19 = a5[1];
    *((_DWORD *)a5 + 4) = 0;
    *a5 = v19;
    v20 = sub_14001B8A4(a5);
    LODWORD(v17) = read_nolock(v20, v13, v18);
    if ( !(_DWORD)v17 )
    {
      _InterlockedOr((volatile signed __int32 *)a5 + 5, 8u);
      return (v11 - v14) / a3;
    }
    if ( (int)v17 < 0 )
    {
LABEL_50:
      _InterlockedOr((volatile signed __int32 *)a5 + 5, 0x10u);
      return (v11 - v14) / a3;
    }
    v12 = v22;
    v17 = (int)v17;
    v14 -= (int)v17;
    v13 += (int)v17;
    goto LABEL_31;
  }
  v21 = sub_14001D43C(a5, 0x7FFFFFFFi64);
  if ( v21 == -1 )
    return (v11 - v14) / a3;
  if ( v22 )
  {
    *v13 = v21;
    --v14;
    v10 = *((_DWORD *)a5 + 8);
    ++v13;
    v12 = v22 - 1;
    v24 = v10;
    goto LABEL_44;
  }
LABEL_47:
  if ( a2 != -1i64 )
    sub_140029E10(a1, 0i64, a2);
  *(_DWORD *)sub_140012138() = 34;
LABEL_5:
  invalid_parameter_noinfo();
  return 0i64;
}


// --- Function: sub_140013CF8 ---
__int64 __fastcall sub_140013CF8(int a1, int a2, int a3, FILE *Stream)
{
  return sub_140013D18(a1, -1, a2, a3, Stream);
}


// --- Function: sub_140013D18 ---
unsigned __int64 __fastcall sub_140013D18(
        _BYTE *a1,
        unsigned __int64 a2,
        unsigned __int64 a3,
        unsigned __int64 a4,
        FILE *Stream)
{
  unsigned __int64 v10; // rdi

  if ( !a3 || !a4 )
    return 0i64;
  if ( !Stream )
  {
    if ( a2 != -1i64 )
      sub_140029E10(a1, 0i64, a2);
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 0i64;
  }
  lock_file(Stream);
  v10 = sub_140013A8C(a1, a2, a3, a4, (__int64 *)Stream);
  unlock_file(Stream);
  return v10;
}


// --- Function: sub_140013DF8 ---
__int64 __fastcall sub_140013DF8(FILE *Stream, __int64 a2, unsigned int a3, __int64 a4)
{
  unsigned int v9; // edi

  if ( Stream && a3 <= 2 )
  {
    lock_file(Stream);
    v9 = sub_140013F90(Stream, a2, a3, a4);
    unlock_file(Stream);
    return v9;
  }
  else
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a4);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_140013E94 ---
char __fastcall sub_140013E94(__int64 a1, signed __int64 a2, int a3)
{
  int v5; // esi
  __int64 v6; // r10
  __int64 v7; // rcx
  __int64 v8; // r9
  __int64 v9; // rax
  unsigned __int64 v10; // rcx
  unsigned __int64 v11; // rax
  unsigned __int64 v12; // rdi
  signed __int64 v13; // rdx
  char result; // al

  if ( a3 == 2 )
    return 0;
  if ( (*(_DWORD *)(a1 + 20) & 0x4C0) == 0 )
    return 0;
  if ( (*(_DWORD *)(a1 + 20) & 6) != 0 )
    return 0;
  v5 = 0;
  if ( *(int *)(a1 + 16) <= 0 )
    return 0;
  v6 = *(int *)(a1 + 24);
  v7 = *(_DWORD *)(a1 + 24) & 0x3F;
  v8 = qword_1400418D0[v6 >> 6];
  if ( *(char *)(v8 + 72 * v7 + 56) < 0 || *(_BYTE *)(v8 + 72 * v7 + 57) )
    return 0;
  if ( !a3 )
  {
    v9 = sub_14001EAB0((unsigned int)v6, 0i64, 1i64);
    if ( v9 < 0 )
      return 0;
    v10 = v9 - *(int *)(a1 + 16);
    v11 = a2 - v10;
    v12 = (unsigned __int64)a2 >> 63;
    if ( (_DWORD)v12 != v10 >> 63 )
    {
      LOBYTE(v5) = v11 > 0x7FFFFFFFFFFFFFFFi64;
      if ( (_DWORD)v12 != v5 )
        return 0;
    }
    a2 = v11;
  }
  if ( *(_QWORD *)(a1 + 8) - *(_QWORD *)a1 <= a2 )
  {
    v13 = *(int *)(a1 + 16);
    if ( a2 <= v13 )
    {
      *(_QWORD *)a1 += a2;
      result = 1;
      *(_DWORD *)(a1 + 16) = v13 - a2;
      return result;
    }
  }
  return 0;
}


// --- Function: sub_140013F90 ---
__int64 __fastcall sub_140013F90(__int64 a1, signed __int64 a2, int a3, __int64 a4)
{
  unsigned int v5; // ebp
  signed __int64 v6; // r14
  __int64 result; // rax
  int v9; // esi

  v5 = a3;
  v6 = a2;
  if ( (*(_DWORD *)(a1 + 20) & 0x2000) != 0 )
  {
    _InterlockedAnd((volatile signed __int32 *)(a1 + 20), 0xFFFFFFF7);
    v9 = 0;
    if ( sub_140013E94(a1, a2, a3) )
    {
      return 0i64;
    }
    else
    {
      if ( v5 == 1 )
      {
        v6 += sub_14001DB3C(a1, a4);
        v5 = 0;
      }
      sub_140013504(a1, a4);
      *(_QWORD *)a1 = *(_QWORD *)(a1 + 8);
      *(_DWORD *)(a1 + 16) = 0;
      if ( (*(_DWORD *)(a1 + 20) & 4) != 0 )
      {
        _InterlockedAnd((volatile signed __int32 *)(a1 + 20), 0xFFFFFFFC);
      }
      else if ( (*(_BYTE *)(a1 + 20) & 0x41) == 65 && (*(_DWORD *)(a1 + 20) & 0x100) == 0 )
      {
        *(_DWORD *)(a1 + 32) = 512;
      }
      LOBYTE(v9) = sub_14001EB4C(*(unsigned int *)(a1 + 24), v6, v5, a4) != -1;
      return (unsigned int)(v9 - 1);
    }
  }
  else
  {
    *(_BYTE *)(a4 + 48) = 1;
    result = 0xFFFFFFFFi64;
    *(_DWORD *)(a4 + 44) = 22;
  }
  return result;
}


// --- Function: sub_14001407C ---
__int64 __fastcall sub_14001407C(FILE *a1, __int64 a2, unsigned int a3)
{
  unsigned int v3; // edi
  int v4; // ebx
  int v5; // ebx
  __int64 v7[2]; // [rsp+20h] [rbp-40h] BYREF
  char v8; // [rsp+30h] [rbp-30h]
  __int128 v9; // [rsp+38h] [rbp-28h]
  char v10; // [rsp+48h] [rbp-18h]
  int v11; // [rsp+4Ch] [rbp-14h]
  char v12; // [rsp+50h] [rbp-10h]
  int v13; // [rsp+54h] [rbp-Ch]
  char v14; // [rsp+58h] [rbp-8h]

  v7[0] = 0i64;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  v14 = 0;
  if ( !dword_1400417F8 )
  {
    v10 = 1;
    v9 = *(_OWORD *)&off_14003F458;
  }
  v3 = sub_140013DF8(a1, a2, a3, (__int64)v7);
  if ( v10 == 2 )
    *(_DWORD *)(v7[0] + 936) &= ~2u;
  if ( v12 )
  {
    v4 = v11;
    *(_DWORD *)(sub_14000FA48((__int64)v7) + 32) = v4;
  }
  if ( v14 )
  {
    v5 = v13;
    *(_DWORD *)(sub_14000FA48((__int64)v7) + 36) = v5;
  }
  return v3;
}


// --- Function: sub_140014154 ---
__int64 __fastcall sub_140014154(__int64 **a1)
{
  __int64 *v2; // rsi
  __int64 v3; // rbp
  char v4; // di
  __int64 v5; // rax
  __int64 v6; // rcx
  __int64 v7; // rbx

  v2 = a1[1];
  v3 = **a1;
  v4 = sub_14001B930(v3);
  v5 = sub_140014270(*a1[2], *a1[3], *a1[4], **a1, (__int64)a1[1]);
  LOBYTE(v6) = v4;
  v7 = v5;
  sub_14001B9F8(v6, v3, v2);
  return v7;
}


// --- Function: sub_1400141D4 ---
__int64 __fastcall sub_1400141D4(__int64 a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5)
{
  __int64 v5; // rax
  __int64 v7; // [rsp+28h] [rbp-48h]
  char v8[8]; // [rsp+30h] [rbp-40h] BYREF
  __int64 v9; // [rsp+38h] [rbp-38h] BYREF
  __int64 v10; // [rsp+40h] [rbp-30h] BYREF
  __int64 v11[5]; // [rsp+48h] [rbp-28h] BYREF
  __int64 v12; // [rsp+80h] [rbp+10h] BYREF
  __int64 v13; // [rsp+88h] [rbp+18h] BYREF
  __int64 v14; // [rsp+90h] [rbp+20h] BYREF
  __int64 v15; // [rsp+98h] [rbp+28h] BYREF

  v15 = a4;
  v14 = a3;
  v13 = a2;
  v12 = a1;
  if ( !a2 || !a3 )
    return 0i64;
  if ( !a4 )
  {
    v5 = a5;
    v7 = a5;
    *(_BYTE *)(a5 + 48) = 1;
    *(_DWORD *)(v5 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, v7);
    return 0i64;
  }
  v9 = a4;
  v11[0] = (__int64)&v15;
  v11[1] = a5;
  v10 = a4;
  v11[2] = (__int64)&v12;
  v11[3] = (__int64)&v13;
  v11[4] = (__int64)&v14;
  return __crt_seh_guarded_call<unsigned __int64>::operator()<_lambda_5d4c3fee44080f75d5d9762853974fe0_,_lambda_532e024f4337e6fc7ad266c2bef9f4ed_ &,_lambda_c87bdc10097eb2402edb8ba9bdf0697b_>(
           v8,
           &v10,
           v11,
           &v9);
}


// --- Function: sub_140014270 ---
unsigned __int64 __fastcall sub_140014270(char *a1, unsigned __int64 a2, unsigned __int64 a3, __int64 a4, __int64 a5)
{
  char *v8; // r13
  __int64 v9; // rax
  int v11; // er15
  unsigned __int64 v12; // rdi
  unsigned __int64 v13; // rsi
  bool i; // zf
  int v15; // eax
  __int64 v16; // r14
  unsigned __int64 v17; // rax
  unsigned int v18; // er14
  unsigned int v19; // eax
  unsigned int v20; // eax
  unsigned int v21; // ecx
  __int64 v22; // [rsp+28h] [rbp-30h]
  unsigned int v23; // [rsp+68h] [rbp+10h]

  v8 = a1;
  if ( !a2 || !a3 )
    return 0i64;
  if ( !a4 )
    goto LABEL_4;
  if ( !a1 )
  {
    v9 = a5;
    v22 = a5;
    goto LABEL_5;
  }
  if ( a3 > 0xFFFFFFFFFFFFFFFFui64 / a2 )
  {
LABEL_4:
    v9 = a5;
    v22 = a5;
LABEL_5:
    *(_BYTE *)(v9 + 48) = 1;
    *(_DWORD *)(v9 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, v22);
    return 0i64;
  }
  if ( (*(_DWORD *)(a4 + 20) & 0x4C0) != 0 )
    v11 = *(_DWORD *)(a4 + 32);
  else
    v11 = 4096;
  v12 = a3 * a2;
  v13 = a3 * a2;
  for ( i = a3 * a2 == 0; !i; i = v13 == 0 )
  {
    if ( (*(_DWORD *)(a4 + 20) & 0xC0) != 0 && (v15 = *(_DWORD *)(a4 + 16)) != 0 )
    {
      if ( v15 < 0 )
        goto LABEL_33;
      if ( (*(_DWORD *)(a4 + 20) & 1) != 0 )
        return (v12 - v13) / a2;
      v16 = v13;
      if ( v13 >= *(int *)(a4 + 16) )
        v16 = *(int *)(a4 + 16);
      sub_140029770(*(_QWORD *)a4, v8, v16);
      *(_DWORD *)(a4 + 16) -= v16;
      v13 -= v16;
      *(_QWORD *)a4 += v16;
    }
    else if ( v13 < (unsigned int)v11 )
    {
      if ( (unsigned int)sub_14001DCC4((unsigned int)*v8, a4, a5) == -1 )
        return (v12 - v13) / a2;
      v11 = *(_DWORD *)(a4 + 32);
      --v13;
      if ( v11 <= 0 )
        v11 = 1;
      v16 = 1i64;
    }
    else
    {
      if ( (*(_DWORD *)(a4 + 20) & 0xC0) != 0 && (unsigned int)sub_140013504(a4, a5) )
        return (v12 - v13) / a2;
      v17 = v13;
      if ( v11 )
        v17 = v13 - v13 % (unsigned int)v11;
      v18 = -2;
      if ( v17 < 0xFFFFFFFE )
        v18 = v17;
      v23 = v18;
      v19 = sub_14001B8A4(a4);
      v20 = sub_14001CFEC(v19, v8, v18, a5);
      if ( v20 == -1 )
        goto LABEL_33;
      v21 = v20;
      if ( v20 > v18 )
        v21 = v18;
      v16 = v21;
      v13 -= v21;
      if ( v20 < v23 )
      {
LABEL_33:
        _InterlockedOr((volatile signed __int32 *)(a4 + 20), 0x10u);
        return (v12 - v13) / a2;
      }
    }
    v8 += v16;
  }
  return a3;
}


// --- Function: sub_140014484 ---
__int64 __fastcall sub_140014484(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  __int64 v4; // rdi
  int v5; // ebx
  int v6; // ebx
  __int64 v8[2]; // [rsp+30h] [rbp-40h] BYREF
  char v9; // [rsp+40h] [rbp-30h]
  __int128 v10; // [rsp+48h] [rbp-28h]
  char v11; // [rsp+58h] [rbp-18h]
  int v12; // [rsp+5Ch] [rbp-14h]
  char v13; // [rsp+60h] [rbp-10h]
  int v14; // [rsp+64h] [rbp-Ch]
  char v15; // [rsp+68h] [rbp-8h]

  v8[0] = 0i64;
  v9 = 0;
  v11 = 0;
  v13 = 0;
  v15 = 0;
  if ( !dword_1400417F8 )
  {
    v11 = 1;
    v10 = *(_OWORD *)&off_14003F458;
  }
  v4 = sub_1400141D4(a1, a2, a3, a4, (__int64)v8);
  if ( v11 == 2 )
    *(_DWORD *)(v8[0] + 936) &= ~2u;
  if ( v13 )
  {
    v5 = v12;
    *(_DWORD *)(sub_14000FA48((__int64)v8) + 32) = v5;
  }
  if ( v15 )
  {
    v6 = v14;
    *(_DWORD *)(sub_14000FA48((__int64)v8) + 36) = v6;
  }
  return v4;
}


// --- Function: sub_140014568 ---
__int64 __fastcall sub_140014568(__int64 a1)
{
  unsigned __int64 v2; // rsi
  __int64 v3; // rax
  __int64 v4; // rcx
  void *v5; // rdi

  v2 = **(_QWORD **)a1 & 0xFFFFFFFFFFFFFFFEui64;
  sub_140013504(**(_QWORD **)(a1 + 8), *(_QWORD *)(a1 + 16));
  sub_1400198FC(**(_QWORD **)(a1 + 8));
  _InterlockedAnd((volatile signed __int32 *)(**(_QWORD **)(a1 + 8) + 20i64), 0xFFFFF81F);
  if ( (**(_BYTE **)(a1 + 24) & 4) != 0 )
  {
    v3 = **(_QWORD **)(a1 + 8);
    v4 = v3 + 28;
    _InterlockedOr((volatile signed __int32 *)(v3 + 20), 0x400u);
    *(_DWORD *)(v3 + 32) = 2;
LABEL_8:
    *(_QWORD *)v3 = v4;
    *(_QWORD *)(v3 + 8) = v4;
    goto LABEL_9;
  }
  v4 = **(_QWORD **)(a1 + 32);
  if ( v4 )
  {
    v3 = **(_QWORD **)(a1 + 8);
    _InterlockedOr((volatile signed __int32 *)(v3 + 20), 0x180u);
    *(_DWORD *)(v3 + 32) = v2;
    goto LABEL_8;
  }
  v5 = calloc_base(v2, 1ui64);
  sub_140018D90(0i64);
  if ( !v5 )
  {
    ++dword_1400413B8;
    return 0xFFFFFFFFi64;
  }
  v3 = **(_QWORD **)(a1 + 8);
  _InterlockedOr((volatile signed __int32 *)(v3 + 20), 0x140u);
  *(_DWORD *)(v3 + 32) = v2;
  *(_QWORD *)v3 = v5;
  *(_QWORD *)(v3 + 8) = v5;
LABEL_9:
  *(_DWORD *)(v3 + 16) = 0;
  return 0i64;
}


// --- Function: sub_140014650 ---
__int64 __fastcall sub_140014650(__int64 a1, __int64 a2, int a3, __int64 a4)
{
  unsigned int v4; // edi
  int v5; // ebx
  int v6; // ebx
  __int64 v8[2]; // [rsp+30h] [rbp-39h] BYREF
  char v9; // [rsp+40h] [rbp-29h]
  __int128 v10; // [rsp+48h] [rbp-21h]
  char v11; // [rsp+58h] [rbp-11h]
  int v12; // [rsp+5Ch] [rbp-Dh]
  char v13; // [rsp+60h] [rbp-9h]
  int v14; // [rsp+64h] [rbp-5h]
  char v15; // [rsp+68h] [rbp-1h]
  __int64 v16; // [rsp+70h] [rbp+7h] BYREF
  __int64 v17; // [rsp+78h] [rbp+Fh] BYREF
  __int64 v18; // [rsp+80h] [rbp+17h] BYREF
  __int64 v19[7]; // [rsp+88h] [rbp+1Fh] BYREF
  int v20; // [rsp+D0h] [rbp+67h] BYREF
  __int64 v21; // [rsp+D8h] [rbp+6Fh] BYREF
  char v22; // [rsp+E0h] [rbp+77h] BYREF
  __int64 v23; // [rsp+E8h] [rbp+7Fh] BYREF

  v8[0] = 0i64;
  v9 = 0;
  v11 = 0;
  v13 = 0;
  v15 = 0;
  if ( !dword_1400417F8 )
  {
    v11 = 1;
    v10 = *(_OWORD *)&off_14003F458;
  }
  v21 = a4;
  v20 = a3;
  v16 = a2;
  v23 = a1;
  if ( a1 && (a3 == 4 || (!a3 || a3 == 64) && (unsigned __int64)(a4 - 2) <= 0x7FFFFFFD) )
  {
    v17 = a1;
    v19[0] = (__int64)&v21;
    v18 = a1;
    v19[1] = (__int64)&v23;
    v19[2] = (__int64)v8;
    v19[3] = (__int64)&v20;
    v19[4] = (__int64)&v16;
    v4 = __crt_seh_guarded_call<int>::operator()<_lambda_a81aa23bb2c9577c1e55b9d0b57d9de4_,_lambda_9a20e10065b92b5193c3597a66cba9d4_ &,_lambda_cb3a421ff86d8a5f008440ee6b28fa9c_>(
           &v22,
           &v18,
           v19,
           &v17);
  }
  else
  {
    v13 = 1;
    v12 = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, (__int64)v8);
    v4 = -1;
  }
  if ( v11 == 2 )
    *(_DWORD *)(v8[0] + 936) &= ~2u;
  if ( v13 )
  {
    v5 = v12;
    *(_DWORD *)(sub_14000FA48((__int64)v8) + 32) = v5;
  }
  if ( v15 )
  {
    v6 = v14;
    *(_DWORD *)(sub_14000FA48((__int64)v8) + 36) = v6;
  }
  return v4;
}


// --- Function: sub_140014788 ---
__int64 __fastcall sub_140014788(int a1, __int64 *a2)
{
  int v4; // eax
  _BYTE *v5; // r9
  _BYTE *v6; // r10
  int v8; // ecx
  __int64 v9; // rdx
  int v10; // eax
  _BYTE *v11; // rcx

  if ( (*((_DWORD *)a2 + 5) & 0x1000) == 0 )
  {
    v4 = sub_14001B8A4(a2);
    v5 = &unk_14003F2B0;
    v6 = (unsigned int)(v4 + 2) <= 1 ? &unk_14003F2B0 : (_BYTE *)(qword_1400418D0[(__int64)v4 >> 6] + 72i64 * (v4 & 0x3F));
    if ( v6[57] )
      goto LABEL_9;
    if ( (unsigned int)(v4 + 2) > 1 )
      v5 = (_BYTE *)(qword_1400418D0[(__int64)v4 >> 6] + 72i64 * (v4 & 0x3F));
    if ( (v5[61] & 1) != 0 )
    {
LABEL_9:
      *(_DWORD *)sub_140012138() = 22;
      invalid_parameter_noinfo();
      return 0xFFFFFFFFi64;
    }
  }
  if ( a1 == -1 )
    return 0xFFFFFFFFi64;
  v8 = *((_DWORD *)a2 + 5);
  if ( (v8 & 1) == 0 && (v8 & 6) != 6 )
    return 0xFFFFFFFFi64;
  if ( !a2[1] )
    sub_14001EB54(a2);
  if ( *a2 == a2[1] )
  {
    if ( *((_DWORD *)a2 + 4) )
      return 0xFFFFFFFFi64;
    ++*a2;
  }
  v9 = *a2;
  v10 = *((_DWORD *)a2 + 5) >> 12;
  v11 = (_BYTE *)(*a2 - 1);
  *a2 = (__int64)v11;
  if ( (v10 & 1) != 0 )
  {
    if ( *v11 != (_BYTE)a1 )
    {
      *a2 = v9;
      return 0xFFFFFFFFi64;
    }
  }
  else
  {
    *v11 = a1;
  }
  ++*((_DWORD *)a2 + 4);
  _InterlockedAnd((volatile signed __int32 *)a2 + 5, 0xFFFFFFF7);
  _InterlockedOr((volatile signed __int32 *)a2 + 5, 1u);
  return (unsigned __int8)a1;
}


// --- Function: sub_1400148A8 ---
__int64 __fastcall sub_1400148A8(int a1, FILE *a2)
{
  unsigned int v5; // edi

  if ( a2 )
  {
    lock_file(a2);
    v5 = sub_140014788(a1, (__int64 *)a2);
    unlock_file(a2);
    return v5;
  }
  else
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_140014930 ---
__int64 __fastcall sub_140014930(int a1)
{
  __int64 v1; // rbx
  unsigned int v2; // edi
  __int64 v4; // rax
  __int64 v5; // [rsp+38h] [rbp+10h] BYREF

  v1 = a1;
  v2 = a1 + 1;
  if ( dword_1400417F8 )
  {
    v4 = sub_140019FF4();
    v5 = *(_QWORD *)(v4 + 144);
    sub_14001A210(v4, &v5);
    if ( v2 <= 0x100 )
      return *(_WORD *)(*(_QWORD *)v5 + 2 * v1) & 2;
    if ( *(int *)(v5 + 8) > 1 )
      return sub_14001BAA4((unsigned int)v1);
  }
  else if ( v2 <= 0x100 )
  {
    return off_14003F300[a1] & 2;
  }
  return 0i64;
}


// --- Function: sub_1400149E0 ---
__int64 __fastcall sub_1400149E0(int a1)
{
  __int64 v1; // rbx
  unsigned int v2; // edi
  __int64 v4; // rax
  __int64 v5; // [rsp+38h] [rbp+10h] BYREF

  v1 = a1;
  v2 = a1 + 1;
  if ( dword_1400417F8 )
  {
    v4 = sub_140019FF4();
    v5 = *(_QWORD *)(v4 + 144);
    sub_14001A210(v4, &v5);
    if ( v2 <= 0x100 )
      return *(_WORD *)(*(_QWORD *)v5 + 2 * v1) & 1;
    if ( *(int *)(v5 + 8) > 1 )
      return sub_14001BAA4((unsigned int)v1);
  }
  else if ( v2 <= 0x100 )
  {
    return off_14003F300[a1] & 1;
  }
  return 0i64;
}


// --- Function: sub_140014AEC ---
__int64 __fastcall sub_140014AEC(unsigned __int64 a1)
{
  __int64 v1; // r8
  unsigned int v2; // ebx
  WORD *v4; // r15
  char *v5; // r14
  char *v6; // rbp
  char *v7; // r13
  UINT *v8; // r12
  char *v9; // rdx
  int i; // eax
  __int64 v11; // rdx
  BYTE *j; // rcx
  int v13; // edx
  __int64 v14; // rax
  _BYTE *v15; // rdx
  __int16 *v16; // r9
  int k; // ecx
  __int16 v18; // ax
  BYTE *m; // rdx
  int v20; // ecx
  __int128 v21; // xmm1
  __int128 v22; // xmm1
  __int128 v23; // xmm1
  __int128 v24; // xmm1
  __int128 v25; // xmm0
  __int64 v26; // rax
  __int128 v27; // xmm1
  __int128 v28; // xmm0
  __int128 v29; // xmm1
  __int128 v30; // xmm0
  __int128 v31; // xmm1
  __int128 v32; // xmm0
  __int128 v33; // xmm1
  __int128 v34; // xmm0
  __int128 v35; // xmm1
  __int128 v36; // xmm0
  __int128 v37; // xmm1
  __int128 v38; // xmm0
  __int128 v39; // xmm1
  __int128 v40; // xmm0
  __int128 v41; // xmm1
  __int128 v42; // xmm0
  __int128 v43; // xmm1
  __int128 v44; // xmm0
  volatile signed __int32 *v45; // rcx
  __int64 result; // rax
  volatile signed __int32 *v47; // rax
  _DWORD *lpMem; // [rsp+50h] [rbp-68h]
  unsigned int MaxCharSize_low; // [rsp+58h] [rbp-60h]
  unsigned __int128 v50; // [rsp+60h] [rbp-58h] BYREF
  struct _cpinfo CPInfo; // [rsp+70h] [rbp-48h] BYREF

  v1 = *(_QWORD *)(a1 + 312);
  v2 = 0;
  v50 = a1;
  v4 = 0i64;
  v5 = 0i64;
  v6 = 0i64;
  v7 = 0i64;
  memset(&CPInfo, 0, sizeof(CPInfo));
  if ( v1 )
  {
    v8 = (UINT *)(a1 + 12);
    lpMem = 0i64;
    if ( !*(_DWORD *)(a1 + 12) && (unsigned int)_acrt_GetLocaleInfoA((struct __crt_locale_pointers *)&v50, a1 + 12) )
      goto LABEL_41;
    lpMem = calloc_base(1ui64, 4ui64);
    sub_140018D90(0i64);
    v4 = (WORD *)calloc_base(0x180ui64, 2ui64);
    sub_140018D90(0i64);
    v5 = (char *)calloc_base(0x180ui64, 1ui64);
    sub_140018D90(0i64);
    v6 = (char *)calloc_base(0x180ui64, 1ui64);
    sub_140018D90(0i64);
    v7 = (char *)calloc_base(0x101ui64, 1ui64);
    sub_140018D90(0i64);
    if ( !lpMem )
      goto LABEL_41;
    if ( !v4 )
      goto LABEL_41;
    if ( !v7 )
      goto LABEL_41;
    if ( !v5 )
      goto LABEL_41;
    if ( !v6 )
      goto LABEL_41;
    v9 = v7;
    for ( i = 0; i < 256; ++i )
      *v9++ = i;
    if ( !GetCPInfo(*v8, &CPInfo) || CPInfo.MaxCharSize > 5 )
      goto LABEL_41;
    MaxCharSize_low = LOWORD(CPInfo.MaxCharSize);
    if ( LOWORD(CPInfo.MaxCharSize) > 1u )
    {
      if ( *(_DWORD *)(a1 + 12) == 65001 )
      {
        LOBYTE(v11) = 32;
        sub_140029E10(v7 + 128, v11, 128i64);
      }
      else
      {
        for ( j = CPInfo.LeadByte; *j; j += 2 )
        {
          if ( !j[1] )
            break;
          v13 = *j;
          if ( v13 <= (unsigned int)j[1] )
          {
            do
            {
              v14 = v13++;
              v7[v14] = 32;
            }
            while ( v13 <= j[1] );
          }
        }
      }
    }
    if ( (unsigned int)sub_14001F3C8(
                         0i64,
                         *(wchar_t **)(a1 + 312),
                         0x100u,
                         v7 + 1,
                         255,
                         v5 + 129,
                         255,
                         *(_DWORD *)(a1 + 12),
                         0)
      && (unsigned int)sub_14001F3C8(
                         0i64,
                         *(wchar_t **)(a1 + 312),
                         0x200u,
                         v7 + 1,
                         255,
                         v6 + 129,
                         255,
                         *(_DWORD *)(a1 + 12),
                         0)
      && (unsigned int)_acrt_GetStringTypeA(0i64, 1u, v4 + 128, *(_DWORD *)(a1 + 12), 0) )
    {
      v4[127] = 0;
      v5[127] = 0;
      v6[127] = 0;
      v5[128] = 0;
      v6[128] = 0;
      if ( MaxCharSize_low > 1 )
      {
        if ( *(_DWORD *)(a1 + 12) == 65001 )
        {
          v15 = v6 + 256;
          v16 = (__int16 *)(v4 + 256);
          for ( k = 128; k <= 255; ++k )
          {
            if ( (unsigned int)(k - 194) > 0x32 )
              v18 = 0;
            else
              v18 = 0x8000;
            *v16++ = v18;
            v15[v5 - v6] = k;
            *v15++ = k;
          }
        }
        else
        {
          for ( m = CPInfo.LeadByte; *m; m += 2 )
          {
            if ( !m[1] )
              break;
            v20 = *m;
            if ( v20 <= (unsigned int)m[1] )
            {
              do
              {
                v4[v20 + 128] = 0x8000;
                v5[v20 + 128] = v20;
                v6[v20 + 128] = v20;
                ++v20;
              }
              while ( v20 <= m[1] );
            }
          }
        }
      }
      v21 = *((_OWORD *)v4 + 33);
      *(_OWORD *)v4 = *((_OWORD *)v4 + 32);
      *((_OWORD *)v4 + 1) = v21;
      v22 = *((_OWORD *)v4 + 35);
      *((_OWORD *)v4 + 2) = *((_OWORD *)v4 + 34);
      *((_OWORD *)v4 + 3) = v22;
      v23 = *((_OWORD *)v4 + 37);
      *((_OWORD *)v4 + 4) = *((_OWORD *)v4 + 36);
      *((_OWORD *)v4 + 5) = v23;
      v24 = *((_OWORD *)v4 + 39);
      *((_OWORD *)v4 + 6) = *((_OWORD *)v4 + 38);
      v25 = *((_OWORD *)v4 + 40);
      v26 = *((_QWORD *)v4 + 94);
      *((_OWORD *)v4 + 7) = v24;
      v27 = *((_OWORD *)v4 + 41);
      *((_OWORD *)v4 + 8) = v25;
      v28 = *((_OWORD *)v4 + 42);
      *((_OWORD *)v4 + 9) = v27;
      v29 = *((_OWORD *)v4 + 43);
      *((_OWORD *)v4 + 10) = v28;
      v30 = *((_OWORD *)v4 + 44);
      *((_OWORD *)v4 + 11) = v29;
      v31 = *((_OWORD *)v4 + 45);
      *((_OWORD *)v4 + 12) = v30;
      v32 = *((_OWORD *)v4 + 46);
      *((_OWORD *)v4 + 13) = v31;
      *((_OWORD *)v4 + 14) = v32;
      *((_QWORD *)v4 + 30) = v26;
      *((_DWORD *)v4 + 62) = *((_DWORD *)v4 + 190);
      v4[126] = v4[382];
      LODWORD(v26) = *((_DWORD *)v5 + 94);
      v33 = *((_OWORD *)v5 + 17);
      *(_OWORD *)v5 = *((_OWORD *)v5 + 16);
      v34 = *((_OWORD *)v5 + 18);
      *((_OWORD *)v5 + 1) = v33;
      v35 = *((_OWORD *)v5 + 19);
      *((_OWORD *)v5 + 2) = v34;
      v36 = *((_OWORD *)v5 + 20);
      *((_OWORD *)v5 + 3) = v35;
      v37 = *((_OWORD *)v5 + 21);
      *((_OWORD *)v5 + 4) = v36;
      v38 = *((_OWORD *)v5 + 22);
      *((_OWORD *)v5 + 5) = v37;
      *(_QWORD *)&v37 = *((_QWORD *)v5 + 46);
      *((_OWORD *)v5 + 6) = v38;
      *((_QWORD *)v5 + 14) = v37;
      *((_DWORD *)v5 + 30) = v26;
      *((_WORD *)v5 + 62) = *((_WORD *)v5 + 190);
      v5[126] = v5[382];
      LODWORD(v26) = *((_DWORD *)v6 + 94);
      v39 = *((_OWORD *)v6 + 17);
      *(_OWORD *)v6 = *((_OWORD *)v6 + 16);
      v40 = *((_OWORD *)v6 + 18);
      *((_OWORD *)v6 + 1) = v39;
      v41 = *((_OWORD *)v6 + 19);
      *((_OWORD *)v6 + 2) = v40;
      v42 = *((_OWORD *)v6 + 20);
      *((_OWORD *)v6 + 3) = v41;
      v43 = *((_OWORD *)v6 + 21);
      *((_OWORD *)v6 + 4) = v42;
      v44 = *((_OWORD *)v6 + 22);
      *((_OWORD *)v6 + 5) = v43;
      *(_QWORD *)&v43 = *((_QWORD *)v6 + 46);
      *((_OWORD *)v6 + 6) = v44;
      *((_QWORD *)v6 + 14) = v43;
      *((_DWORD *)v6 + 30) = v26;
      *((_WORD *)v6 + 62) = *((_WORD *)v6 + 190);
      v6[126] = v6[382];
      v45 = *(volatile signed __int32 **)(a1 + 256);
      if ( v45 )
      {
        if ( _InterlockedExchangeAdd(v45, 0xFFFFFFFF) == 1 )
        {
          sub_140018D90((LPVOID)(*(_QWORD *)(a1 + 264) - 254i64));
          sub_140018D90((LPVOID)(*(_QWORD *)(a1 + 272) - 128i64));
          sub_140018D90((LPVOID)(*(_QWORD *)(a1 + 280) - 128i64));
          sub_140018D90(*(LPVOID *)(a1 + 256));
        }
      }
      *lpMem = 1;
      *(_QWORD *)(a1 + 256) = lpMem;
      *(_QWORD *)a1 = v4 + 128;
      *(_QWORD *)(a1 + 264) = v4 + 127;
      *(_QWORD *)(a1 + 272) = v5 + 128;
      *(_QWORD *)(a1 + 280) = v6 + 128;
      *(_DWORD *)(a1 + 8) = MaxCharSize_low;
    }
    else
    {
LABEL_41:
      sub_140018D90(lpMem);
      sub_140018D90(v4);
      sub_140018D90(v5);
      sub_140018D90(v6);
      v2 = 1;
    }
    sub_140018D90(v7);
    return v2;
  }
  else
  {
    v47 = *(volatile signed __int32 **)(a1 + 256);
    if ( v47 )
      _InterlockedDecrement(v47);
    *(_QWORD *)(a1 + 256) = 0i64;
    *(_QWORD *)a1 = asc_140031120;
    *(_QWORD *)(a1 + 272) = &unk_1400313A0;
    *(_QWORD *)(a1 + 280) = &unk_140031520;
    result = 0i64;
    *(_QWORD *)(a1 + 264) = 0i64;
    *(_DWORD *)(a1 + 8) = 1;
  }
  return result;
}


// --- Function: sub_140015130 ---
void *__fastcall sub_140015130(__int64 a1)
{
  __int64 v2; // rbx
  __int64 v3; // rbx
  void *v4; // rax
  void *v5; // rsi

  if ( !a1 )
    return 0i64;
  v2 = -1i64;
  do
    ++v2;
  while ( *(_WORD *)(a1 + 2 * v2) );
  v3 = v2 + 1;
  v4 = j__malloc_base(2 * v3);
  v5 = v4;
  if ( !v4 )
    return 0i64;
  if ( (unsigned int)sub_14001F460(v4, v3, a1) )
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  return v5;
}


// --- Function: sub_140015270 ---
__int64 __fastcall sub_140015270(char *a1, unsigned int *a2)
{
  unsigned int v4; // edi
  __int64 v5; // r10
  __int64 v6; // rbp
  unsigned __int64 v7; // r12
  int v8; // ebp
  unsigned int v9; // ebx
  __int64 result; // rax
  unsigned int v11; // ebx
  __int64 v12; // rdi
  unsigned __int64 v13; // r14
  __int64 v14; // rax
  unsigned __int64 v15; // rtt
  __int64 v16; // rdx
  int v17; // er8
  int v18; // er9
  signed __int64 v19; // r11
  char *v20; // rcx
  unsigned int v21; // er9
  unsigned int v22; // er11
  bool v23; // zf
  int v24; // eax
  int v25; // ebx
  char v26; // r14
  unsigned int v27; // eax
  unsigned int v28; // er9
  unsigned int v29; // er11
  int v30; // er12
  __int64 v31; // r11
  __int64 v32; // r13
  unsigned int v33; // edx
  __int64 v34; // r11
  unsigned __int64 v35; // r8
  unsigned __int64 v36; // r9
  unsigned __int64 v37; // r8
  unsigned __int64 v38; // rax
  unsigned __int64 v39; // rax
  unsigned __int64 v40; // r10
  unsigned int v41; // er11
  unsigned int *v42; // r14
  __int64 v43; // rax
  unsigned __int64 v44; // r10
  unsigned int v45; // er8
  __int64 v46; // rcx
  unsigned int v47; // eax
  unsigned __int64 v48; // rdx
  unsigned int *v49; // r11
  unsigned int v50; // er10
  unsigned __int64 v51; // r8
  __int64 v52; // rcx
  char *v53; // rdx
  unsigned __int64 v54; // r8
  unsigned int v55; // er10
  unsigned int i; // ecx
  __int64 v57; // rax
  unsigned __int64 v58; // [rsp+20h] [rbp-238h]
  unsigned __int64 v59; // [rsp+28h] [rbp-230h]
  __int64 v60; // [rsp+30h] [rbp-228h]
  char v61; // [rsp+38h] [rbp-220h]
  char Source[468]; // [rsp+44h] [rbp-214h] BYREF
  char v63; // [rsp+260h] [rbp+8h]
  unsigned int v65; // [rsp+270h] [rbp+18h]
  unsigned int v66; // [rsp+278h] [rbp+20h]

  if ( !*(_DWORD *)a1 )
    return 0i64;
  v4 = *a2;
  if ( !*a2 )
    return 0i64;
  v5 = (unsigned int)(*(_DWORD *)a1 - 1);
  v6 = v4 - 1;
  if ( v4 == 1 )
  {
    v7 = a2[1];
    v8 = 0;
    if ( (_DWORD)v7 == 1 )
    {
      v9 = *((_DWORD *)a1 + 1);
      *(_DWORD *)a1 = 0;
      memcpy_s(a1 + 4, 0x1CCui64, Source, 0i64);
      return v9;
    }
    else if ( *(_DWORD *)a1 == 1 )
    {
      v11 = *((_DWORD *)a1 + 1);
      *(_DWORD *)a1 = 0;
      memcpy_s(a1 + 4, 0x1CCui64, Source, 0i64);
      result = v11 / (unsigned int)v7;
      *((_DWORD *)a1 + 1) = v11 % (unsigned int)v7;
      LOBYTE(v8) = v11 % (unsigned int)v7 != 0;
      *(_DWORD *)a1 = v8;
    }
    else
    {
      v12 = 0i64;
      v13 = 0i64;
      if ( *(_DWORD *)a1 )
      {
        do
        {
          v14 = *(unsigned int *)&a1[4 * v5 + 4];
          v5 = (unsigned int)(v5 - 1);
          v15 = (v13 << 32) | v14;
          v13 = v15 % v7;
          v12 = (unsigned int)(v15 / v7) + (v12 << 32);
        }
        while ( (_DWORD)v5 != -1 );
      }
      *(_DWORD *)a1 = 0;
      memcpy_s(a1 + 4, 0x1CCui64, Source, 0i64);
      *(_QWORD *)(a1 + 4) = v13;
      result = v12;
      LOBYTE(v8) = HIDWORD(v13) != 0;
      *(_DWORD *)a1 = v8 + 1;
    }
    return result;
  }
  if ( (unsigned int)v6 > (unsigned int)v5 )
    return 0i64;
  v16 = (int)v5;
  v17 = v5 - v6;
  v18 = *(_DWORD *)a1 - 1;
  if ( (int)v5 < (__int64)((int)v5 - (int)v6) )
    goto LABEL_18;
  v19 = (char *)&a2[-v17] - a1;
  v20 = &a1[4 * (int)v5 + 4];
  while ( *(_DWORD *)&v20[v19] == *(_DWORD *)v20 )
  {
    --v18;
    --v16;
    v20 -= 4;
    if ( v16 < v17 )
      goto LABEL_18;
  }
  if ( a2[v18 - v17 + 1] < *(_DWORD *)&a1[4 * v18 + 4] )
LABEL_18:
    ++v17;
  if ( !v17 )
    return 0i64;
  v21 = a2[v6 + 1];
  v22 = a2[v4 - 1];
  v23 = !_BitScanReverse((unsigned int *)&v24, v21);
  v65 = v22;
  if ( v23 )
  {
    v25 = 32;
    v63 = 0;
    v26 = 0;
    goto LABEL_24;
  }
  v25 = 31 - v24;
  v26 = 32 - (31 - v24);
  v63 = v26;
  if ( v24 != 31 )
  {
LABEL_24:
    v27 = v21 << v25;
    v28 = v22 >> v26;
    v29 = v22 << v25;
    v21 = v27 | v28;
    v65 = v29;
    if ( v4 > 2 )
      v65 = (a2[v4 - 2] >> v26) | v29;
  }
  v30 = v17 - 1;
  v60 = 0i64;
  v31 = 0i64;
  if ( v17 - 1 >= 0 )
  {
    v61 = v26;
    v32 = v30 + v4;
    v59 = v21;
    do
    {
      if ( (unsigned int)v32 > (unsigned int)v5 )
        v33 = 0;
      else
        v33 = *(_DWORD *)&a1[4 * v32 + 4];
      v66 = v33;
      v34 = *(unsigned int *)&a1[4 * (unsigned int)(v32 - 2) + 4];
      LODWORD(v58) = *(_DWORD *)&a1[4 * (unsigned int)(v32 - 1) + 4];
      HIDWORD(v58) = v33;
      if ( v25 )
      {
        v35 = (v58 << v25) | ((unsigned __int64)(unsigned int)v34 >> v61);
        v34 = (unsigned int)((_DWORD)v34 << v25);
        if ( (unsigned int)v32 >= 3 )
          v34 = (*(_DWORD *)&a1[4 * (unsigned int)(v32 - 3) + 4] >> v26) | (unsigned int)v34;
      }
      else
      {
        v35 = v58;
      }
      v36 = v35 / v59;
      v37 = (unsigned int)(v35 % v59);
      if ( v36 > 0xFFFFFFFF )
      {
        v38 = v36 - 0xFFFFFFFF;
        v36 = 0xFFFFFFFFi64;
        v37 += v59 * v38;
      }
      if ( v37 <= 0xFFFFFFFF )
      {
        v39 = v36 * v65;
        do
        {
          if ( v39 <= (v34 | (v37 << 32)) )
            break;
          --v36;
          v39 -= v65;
          v37 += v59;
        }
        while ( v37 <= 0xFFFFFFFF );
        v26 = v63;
      }
      if ( v36 )
      {
        v40 = 0i64;
        v41 = 0;
        if ( v4 )
        {
          v42 = a2 + 1;
          do
          {
            v43 = *v42++;
            v44 = v36 * v43 + v40;
            v45 = v44;
            v46 = v41 + v30;
            v47 = *(_DWORD *)&a1[4 * v46 + 4];
            v48 = HIDWORD(v44);
            v40 = HIDWORD(v44) + 1;
            if ( v47 >= v45 )
              v40 = v48;
            ++v41;
            *(_DWORD *)&a1[4 * v46 + 4] = v47 - v45;
          }
          while ( v41 < v4 );
          v26 = v63;
        }
        v49 = a2 + 1;
        if ( v66 < v40 )
        {
          v50 = 0;
          if ( v4 )
          {
            v51 = 0i64;
            do
            {
              v52 = *v49;
              v53 = &a1[4 * v50++ + 4 * v30];
              ++v49;
              v54 = v52 + *((unsigned int *)v53 + 1) + v51;
              *((_DWORD *)v53 + 1) = v54;
              v51 = HIDWORD(v54);
            }
            while ( v50 < v4 );
          }
          LODWORD(v36) = v36 - 1;
        }
        LODWORD(v5) = v32 - 1;
      }
      v32 = (unsigned int)(v32 - 1);
      v31 = (unsigned int)v36 + (v60 << 32);
      --v30;
      v60 = v31;
    }
    while ( v30 >= 0 );
  }
  v55 = v5 + 1;
  for ( i = v55; i < *(_DWORD *)a1; *(_DWORD *)&a1[4 * v57 + 4] = 0 )
    v57 = i++;
  for ( *(_DWORD *)a1 = v55; v55; *(_DWORD *)a1 = v55 )
  {
    if ( *(_DWORD *)&a1[4 * --v55 + 4] )
      break;
  }
  return v31;
}


// --- Function: sub_140015808 ---
__int64 __fastcall sub_140015808(_BYTE *a1, __int64 a2, __int64 a3, unsigned int a4)
{
  void *v7; // rax
  unsigned int v8; // edx
  int v10; // eax
  __int64 v11; // rsi
  unsigned int LastError; // eax
  void *v13; // rax
  unsigned int v14; // er8
  int v15; // eax

  if ( !a1 )
  {
    if ( *(_BYTE *)(a2 + 40) )
    {
      sub_140018D90(*(LPVOID *)(a2 + 16));
      *(_BYTE *)(a2 + 40) = 0;
    }
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
LABEL_5:
    *(_QWORD *)(a2 + 32) = 0i64;
    return 0i64;
  }
  if ( !*a1 )
  {
    if ( !*(_QWORD *)(a2 + 24) )
    {
      if ( *(_BYTE *)(a2 + 40) )
      {
        sub_140018D90(*(LPVOID *)(a2 + 16));
        *(_BYTE *)(a2 + 40) = 0;
      }
      v7 = malloc_base(2ui64);
      *(_QWORD *)(a2 + 16) = v7;
      v8 = v7 == 0i64 ? 0xC : 0;
      if ( v7 )
        v8 = 0;
      *(_BYTE *)(a2 + 40) = v7 != 0i64;
      *(_QWORD *)(a2 + 24) = v7 != 0i64;
      if ( v8 )
        return v8;
    }
    **(_WORD **)(a2 + 16) = 0;
    goto LABEL_5;
  }
  v10 = sub_14001FCE8(a4, 9i64, a1);
  v11 = v10;
  if ( !v10 )
    goto LABEL_16;
  if ( (unsigned __int64)v10 > *(_QWORD *)(a2 + 24) )
  {
    if ( *(_BYTE *)(a2 + 40) )
    {
      sub_140018D90(*(LPVOID *)(a2 + 16));
      *(_BYTE *)(a2 + 40) = 0;
    }
    v13 = malloc_base(2 * v11);
    *(_QWORD *)(a2 + 16) = v13;
    v14 = v13 == 0i64 ? 0xC : 0;
    if ( v13 )
      v14 = 0;
    *(_BYTE *)(a2 + 40) = v13 != 0i64;
    *(_QWORD *)(a2 + 24) = v11 & -(__int64)(v13 != 0i64);
    if ( v14 )
      return v14;
  }
  v15 = sub_14001FCE8(a4, 9i64, a1);
  if ( !v15 )
  {
LABEL_16:
    LastError = GetLastError();
    sub_1400120C8(LastError);
    return *(unsigned int *)sub_140012138();
  }
  *(_QWORD *)(a2 + 32) = v15 - 1i64;
  return 0i64;
}


// --- Function: sub_1400159A8 ---
__int64 __fastcall sub_1400159A8(_WORD *a1, __int64 a2, __int64 a3, int a4)
{
  int v6; // edi
  __int64 result; // rax
  int v8; // eax
  unsigned int LastError; // eax
  unsigned __int64 v10; // rcx
  int v11; // eax

  v6 = (int)a1;
  if ( !a1 )
  {
    if ( *(_BYTE *)(a2 + 40) )
      *(_BYTE *)(a2 + 40) = 0;
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
    goto LABEL_5;
  }
  if ( *a1 )
  {
    v8 = sub_14001FD78(a4, 0, (_DWORD)a1, -1, 0, 0, 0i64, 0i64);
    if ( v8 )
    {
      v10 = *(_QWORD *)(a2 + 24);
      if ( v8 > v10 )
      {
        if ( *(_BYTE *)(a2 + 40) )
          *(_BYTE *)(a2 + 40) = 0;
        goto LABEL_10;
      }
      v11 = sub_14001FD78(a4, 0, v6, -1, *(_QWORD *)(a2 + 16), v10, 0i64, 0i64);
      if ( v11 )
      {
        *(_QWORD *)(a2 + 32) = v11 - 1i64;
        return 0i64;
      }
    }
    LastError = GetLastError();
    sub_1400120C8(LastError);
    return *(unsigned int *)sub_140012138();
  }
  if ( !*(_QWORD *)(a2 + 24) )
  {
    if ( *(_BYTE *)(a2 + 40) )
      *(_BYTE *)(a2 + 40) = 0;
LABEL_10:
    *(_DWORD *)sub_140012138() = 34;
    result = 34i64;
    *(_BYTE *)(a2 + 40) = 0;
    *(_QWORD *)(a2 + 24) = 0i64;
    return result;
  }
  **(_BYTE **)(a2 + 16) = 0;
LABEL_5:
  *(_QWORD *)(a2 + 32) = 0i64;
  return 0i64;
}


// --- Function: sub_140015AD0 ---
_BYTE *__fastcall sub_140015AD0(__m128i *a1, unsigned __int64 a2)
{
  unsigned __int64 v6; // r10
  __int64 v7; // r8
  _BYTE *v8; // rax
  bool v9; // zf
  __int8 *v10; // r8
  _BYTE *v11; // rdx
  __int8 *v12; // rdx
  __int8 *v13; // r10
  _BYTE *result; // rax
  _BYTE *v16; // r10
  __int64 v17; // rcx
  __m128i *v18; // r8
  __m128i *i; // rax
  __m128i *v20; // r10
  __m128i *v21; // rcx

  if ( dword_14003F098 >= 5 )
  {
    v6 = 0i64;
    v7 = (unsigned __int8)a1 & 0x1F;
    v8 = (_BYTE *)(32 - v7);
    v9 = v7 == 0;
    v10 = (__int8 *)a1;
    if ( !v9 )
      v6 = (unsigned __int64)v8;
    if ( a2 < v6 )
      v6 = a2;
    if ( a1 != (__m128i *)&a1->m128i_i8[v6] )
    {
      do
      {
        if ( !*v10 )
          break;
        ++v10;
      }
      while ( v10 != &a1->m128i_i8[v6] );
    }
    v11 = (_BYTE *)(v10 - (__int8 *)a1);
    if ( v10 - (__int8 *)a1 == v6 )
    {
      v12 = v10;
      v13 = &v10[a2 - v6 - (((_BYTE)a2 - (_BYTE)v6) & 0x1F)];
      if ( v10 != v13 )
      {
        do
        {
          __asm
          {
            vpxor   xmm1, xmm1, xmm1
            vpcmpeqb ymm1, ymm1, ymmword ptr [rdx]
            vpmovmskb eax, ymm1
            vzeroupper
          }
          if ( _EAX )
            break;
          v12 += 32;
        }
        while ( v12 != v13 );
      }
      for ( ; v12 != &a1->m128i_i8[a2]; ++v12 )
      {
        if ( !*v12 )
          break;
      }
      return (_BYTE *)(v12 - (__int8 *)a1);
    }
    return v11;
  }
  if ( dword_14003F098 < 1 )
  {
    v21 = (__m128i *)((char *)a1 + a2);
    for ( i = a1; i != v21; i = (__m128i *)((char *)i + 1) )
    {
      if ( !i->m128i_i8[0] )
        break;
    }
    return (_BYTE *)((char *)i - (char *)a1);
  }
  v16 = 0i64;
  v17 = (unsigned __int8)a1 & 0xF;
  v18 = a1;
  if ( v17 )
    v16 = (_BYTE *)(16 - v17);
  if ( a2 < (unsigned __int64)v16 )
    v16 = (_BYTE *)a2;
  if ( a1 != (__m128i *)((char *)a1 + (_QWORD)v16) )
  {
    do
    {
      if ( !v18->m128i_i8[0] )
        break;
      v18 = (__m128i *)((char *)v18 + 1);
    }
    while ( v18 != (__m128i *)((char *)a1 + (_QWORD)v16) );
  }
  result = (_BYTE *)((char *)v18 - (char *)a1);
  if ( (_BYTE *)((char *)v18 - (char *)a1) == v16 )
  {
    i = v18;
    v20 = (__m128i *)((char *)v18 + a2 - (_QWORD)v16 - (((_BYTE)a2 - (_BYTE)v16) & 0xF));
    if ( v18 != v20 )
    {
      do
      {
        if ( _mm_movemask_epi8(_mm_cmpeq_epi8((__m128i)0i64, *i)) )
          break;
        ++i;
      }
      while ( i != v20 );
    }
    if ( i != (__m128i *)&a1->m128i_i8[a2] )
    {
      while ( i->m128i_i8[0] )
      {
        i = (__m128i *)((char *)i + 1);
        if ( i == (__m128i *)&a1->m128i_i8[a2] )
          return (_BYTE *)((char *)i - (char *)a1);
      }
    }
    return (_BYTE *)((char *)i - (char *)a1);
  }
  return result;
}


// --- Function: sub_140015C60 ---
__int64 __fastcall sub_140015C60(_WORD *a1, unsigned __int64 a2)
{
  _WORD *v6; // rax
  _WORD *v7; // rdx
  __int64 result; // rax
  unsigned __int64 v9; // r10
  __int64 v10; // rcx
  _WORD *v11; // rdx
  unsigned __int64 v12; // r10
  _WORD *v13; // rax
  __int64 v14; // rdx
  _WORD *v15; // r8
  _WORD *i; // rdx
  _WORD *j; // rax
  _WORD *v19; // rcx
  _WORD *k; // rax
  unsigned __int64 v21; // r10
  __int64 v22; // rcx
  _WORD *v23; // rax
  unsigned __int64 v24; // r10
  _WORD *v25; // rcx
  __m128i *v26; // r8
  __m128i *m; // rcx
  __m128i *n; // rax
  _WORD *v29; // rcx

  if ( dword_14003F098 >= 5 )
  {
    if ( ((unsigned __int8)a1 & 1) != 0 )
    {
      v6 = &a1[a2];
      v7 = a1;
      if ( a1 != v6 )
      {
        while ( *v7 )
        {
          if ( ++v7 == v6 )
            return v7 - a1;
        }
      }
    }
    else
    {
      v9 = 0i64;
      v10 = (unsigned __int8)a1 & 0x1F;
      v11 = a1;
      if ( v10 )
        v9 = 32 - v10;
      v12 = v9 >> 1;
      if ( a2 < v12 )
        v12 = a2;
      v13 = &a1[v12];
      if ( a1 != v13 )
      {
        do
        {
          if ( !*v11 )
            break;
          ++v11;
        }
        while ( v11 != v13 );
      }
      v14 = v11 - a1;
      if ( v14 != v12 )
        return v14;
      v15 = &a1[v14];
      for ( i = &a1[v14 + a2 - v12 - (((_BYTE)a2 - (_BYTE)v12) & 0x1F)]; v15 != i; v15 += 16 )
      {
        __asm
        {
          vpxor   xmm1, xmm1, xmm1
          vpcmpeqw ymm1, ymm1, ymmword ptr [r8]
          vpmovmskb eax, ymm1
          vzeroupper
        }
        if ( _EAX )
          break;
      }
      for ( j = &a1[a2]; v15 != j; ++v15 )
      {
        if ( !*v15 )
          break;
      }
      v7 = v15;
    }
    return v7 - a1;
  }
  if ( dword_14003F098 < 1 )
  {
    v29 = &a1[a2];
    for ( k = a1; k != v29; ++k )
    {
      if ( !*k )
        break;
    }
    return k - a1;
  }
  if ( ((unsigned __int8)a1 & 1) != 0 )
  {
    v19 = &a1[a2];
    k = a1;
    if ( a1 != v19 )
    {
      while ( *k )
      {
        if ( ++k == v19 )
          return k - a1;
      }
    }
    return k - a1;
  }
  v21 = 0i64;
  v22 = (unsigned __int8)a1 & 0xF;
  if ( v22 )
    v21 = 16 - v22;
  v23 = a1;
  v24 = v21 >> 1;
  if ( a2 < v24 )
    v24 = a2;
  v25 = &a1[v24];
  if ( a1 != v25 )
  {
    do
    {
      if ( !*v23 )
        break;
      ++v23;
    }
    while ( v23 != v25 );
  }
  result = v23 - a1;
  if ( result == v24 )
  {
    v26 = (__m128i *)&a1[result];
    for ( m = (__m128i *)&a1[result + a2 - v24 - (((_BYTE)a2 - (_BYTE)v24) & 0xF)]; v26 != m; ++v26 )
    {
      if ( _mm_movemask_epi8(_mm_cmpeq_epi16((__m128i)0i64, *v26)) )
        break;
    }
    for ( n = (__m128i *)&a1[a2]; v26 != n; v26 = (__m128i *)((char *)v26 + 2) )
    {
      if ( !v26->m128i_i16[0] )
        break;
    }
    return ((char *)v26 - (char *)a1) >> 1;
  }
  return result;
}


// --- Function: sub_140015E70 ---
unsigned int (__fastcall *__fastcall sub_140015E70(__int64 a1))(__int64)
{
  unsigned int (__fastcall *result)(__int64); // rax
  unsigned int v3; // ebx

  result = (unsigned int (__fastcall *)(__int64))sub_140015EC0();
  v3 = 0;
  if ( result )
  {
    LOBYTE(v3) = result(a1) != 0;
    return (unsigned int (__fastcall *)(__int64))v3;
  }
  return result;
}


// --- Function: sub_140015EB0 ---
void __fastcall sub_140015EB0(__int64 a1)
{
  qword_140041638 = a1;
}


// --- Function: sub_140015EC0 ---
__int64 sub_140015EC0()
{
  __int64 v0; // rbx

  _vcrt_lock(0i64);
  v0 = __ROR8__(_security_cookie ^ qword_140041638, _security_cookie & 0x3F);
  _vcrt_unlock(0i64);
  return v0;
}


// --- Function: sub_140015F6C ---
void __noreturn sub_140015F6C()
{
  void (*v0)(void); // rax

  v0 = *(void (**)(void))(sub_140019FF4() + 24);
  if ( v0 )
    v0();
  abort();
}


// --- Function: sub_140015F8C ---
__int64 __fastcall sub_140015F8C(int a1, __int64 a2)
{
  _QWORD *v4; // rax
  _QWORD *v5; // rbx
  __int64 v6; // rcx
  __int64 v7; // rax
  void (__fastcall *v9)(__int64); // r8
  __int64 v10; // rbp
  __int64 v11; // rcx
  __int64 v12; // rdx
  unsigned int v13; // edi
  __int64 v14; // rdx
  __int64 v15; // rcx

  v4 = (_QWORD *)sub_14001A054();
  v5 = v4;
  if ( !v4 )
    return 0i64;
  v6 = *v4;
  v7 = v6;
  if ( v6 == v6 + 192 )
    return 0i64;
  while ( *(_DWORD *)v7 != a1 )
  {
    v7 += 16i64;
    if ( v7 == v6 + 192 )
      return 0i64;
  }
  if ( !v7 )
    return 0i64;
  v9 = *(void (__fastcall **)(__int64))(v7 + 8);
  if ( !v9 )
    return 0i64;
  if ( v9 == (void (__fastcall *)(__int64))5 )
  {
    *(_QWORD *)(v7 + 8) = 0i64;
    return 1i64;
  }
  if ( v9 != (void (__fastcall *)(__int64))1 )
  {
    v10 = v5[1];
    v5[1] = a2;
    if ( *(_DWORD *)(v7 + 4) != 8 )
    {
      v15 = *(unsigned int *)(v7 + 4);
      *(_QWORD *)(v7 + 8) = 0i64;
      v9(v15);
      goto LABEL_37;
    }
    v11 = v6 + 48;
    v12 = v11 + 144;
    while ( v11 != v12 )
    {
      *(_QWORD *)(v11 + 8) = 0i64;
      v11 += 16i64;
    }
    v13 = *((_DWORD *)v5 + 4);
    switch ( *(_DWORD *)v7 )
    {
      case 0xC000008D:
        v14 = 130i64;
        break;
      case 0xC000008E:
        v14 = 131i64;
        break;
      case 0xC000008F:
        v14 = 134i64;
        break;
      case 0xC0000090:
        v14 = 129i64;
        break;
      case 0xC0000091:
        v14 = 132i64;
        break;
      case 0xC0000092:
        v14 = 138i64;
        break;
      case 0xC0000093:
        v14 = 133i64;
        break;
      case 0xC00002B4:
        v14 = 142i64;
        break;
      default:
        v14 = v13;
        if ( *(_DWORD *)v7 != -1073741131 )
        {
LABEL_35:
          ((void (__fastcall *)(__int64, __int64, void (__fastcall *)(__int64), _QWORD))v9)(8i64, v14, v9, 0i64);
          *((_DWORD *)v5 + 4) = v13;
LABEL_37:
          v5[1] = v10;
          return 0xFFFFFFFFi64;
        }
        v14 = 141i64;
        break;
    }
    *((_DWORD *)v5 + 4) = v14;
    goto LABEL_35;
  }
  return 0xFFFFFFFFi64;
}


// --- Function: sub_140016130 ---
int *__fastcall sub_140016130(int **a1)
{
  int v2; // ecx
  _onexit_table_t *v3; // rcx
  int *result; // rax

  if ( byte_140041650 )
    return result;
  _InterlockedExchange(&dword_140041640, 1);
  v2 = **a1;
  if ( !v2 )
  {
    if ( qword_140041648 != _security_cookie )
      ((void (__fastcall *)(_QWORD, _QWORD, _QWORD))__ROR8__(
                                                      qword_140041648 ^ _security_cookie,
                                                      _security_cookie & 0x3F))(
        0i64,
        0i64,
        0i64);
    v3 = &stru_140041788;
    goto LABEL_8;
  }
  if ( v2 == 1 )
  {
    v3 = (_onexit_table_t *)&unk_1400417A0;
LABEL_8:
    sub_140016E90(v3);
  }
  if ( !**a1 )
    sub_140017154(&unk_14002C3B0, &unk_14002C3D0);
  sub_140017154(&unk_14002C3D8, &unk_14002C3E0);
  result = a1[1];
  if ( !*result )
  {
    byte_140041650 = 1;
    result = a1[2];
    *(_BYTE *)result = 1;
  }
  return result;
}


// --- Function: sub_1400161F0 ---
__int64 __fastcall sub_1400161F0(UINT uExitCode, int a2, int a3)
{
  HMODULE ModuleHandleW; // rax
  char *v5; // rcx
  __int64 result; // rax
  char v7[4]; // [rsp+20h] [rbp-30h] BYREF
  int v8; // [rsp+24h] [rbp-2Ch] BYREF
  int v9; // [rsp+28h] [rbp-28h] BYREF
  __int64 v10; // [rsp+30h] [rbp-20h]
  __int64 v11[3]; // [rsp+38h] [rbp-18h] BYREF
  int v12; // [rsp+68h] [rbp+18h] BYREF
  int v13; // [rsp+70h] [rbp+20h] BYREF
  char v14; // [rsp+78h] [rbp+28h] BYREF

  v13 = a3;
  v12 = a2;
  v10 = -2i64;
  if ( !a3 )
  {
    ModuleHandleW = GetModuleHandleW(0i64);
    if ( ModuleHandleW )
    {
      if ( *(_WORD *)ModuleHandleW == 23117 )
      {
        v5 = (char *)ModuleHandleW + *((int *)ModuleHandleW + 15);
        if ( *(_DWORD *)v5 == 17744 && *((_WORD *)v5 + 12) == 523 && *((_DWORD *)v5 + 33) > 0xEu && *((_DWORD *)v5 + 62) )
          sub_140016304(uExitCode);
      }
    }
  }
  v14 = 0;
  v11[0] = (__int64)&v12;
  v11[1] = (__int64)&v13;
  v11[2] = (__int64)&v14;
  v8 = 2;
  v9 = 2;
  result = __crt_seh_guarded_call<void>::operator()<_lambda_99476a1ad63dd22509b5d3e65b0ffc95_,_lambda_ad1ced32f4ac17aa236e5ef05d6b3b7c_ &,_lambda_f7424dd8d45958661754dc4f2697e9c3_>(
             v7,
             &v9,
             v11,
             &v8);
  if ( !v13 )
  {
    result = sub_140020168();
    if ( (_DWORD)result != 1 )
      result = sub_140020134();
    if ( !v13 )
      sub_1400162D4(uExitCode);
  }
  return result;
}


// --- Function: sub_1400162D4 ---
void __fastcall __noreturn sub_1400162D4(UINT uExitCode, char a2)
{
  HANDLE CurrentProcess; // rax

  if ( a2 )
  {
    CurrentProcess = GetCurrentProcess();
    TerminateProcess(CurrentProcess, uExitCode);
  }
  sub_140016304(uExitCode);
  ExitProcess(uExitCode);
}


// --- Function: sub_140016304 ---
int __fastcall sub_140016304(unsigned int a1)
{
  FARPROC CorExitProcess; // rax
  HMODULE v3; // rcx
  HMODULE phModule; // [rsp+48h] [rbp+10h] BYREF

  phModule = 0i64;
  LODWORD(CorExitProcess) = GetModuleHandleExW(0, L"mscoree.dll", &phModule);
  v3 = phModule;
  if ( (_DWORD)CorExitProcess )
  {
    CorExitProcess = GetProcAddress(phModule, "CorExitProcess");
    if ( CorExitProcess )
      LODWORD(CorExitProcess) = ((__int64 (__fastcall *)(_QWORD))CorExitProcess)(a1);
    v3 = phModule;
  }
  if ( v3 )
    LODWORD(CorExitProcess) = FreeLibrary(v3);
  return (int)CorExitProcess;
}


// --- Function: sub_140016368 ---
void __fastcall sub_140016368(__int64 a1)
{
  qword_140041648 = a1;
}


// --- Function: sub_14001639C ---
uintptr_t __fastcall sub_14001639C(__int64 a1)
{
  uintptr_t result; // rax

  if ( qword_140041648 != _security_cookie )
    sub_140015F6C();
  result = _security_cookie & 0x3F;
  qword_140041648 = _security_cookie ^ __ROR8__(a1, 64 - (unsigned __int8)result);
  return result;
}


// --- Function: sub_1400163D8 ---
__int64 __fastcall sub_1400163D8(UINT a1)
{
  return sub_1400161F0(a1, 0, 0);
}


// --- Function: sub_140016604 ---
__int64 __fastcall sub_140016604(int a1)
{
  unsigned int v1; // edi
  void *v3; // rsi
  int v4; // er15
  __int64 v5; // rax
  void *v6; // rbx
  void *v7; // rcx
  unsigned int v8; // esi
  void *v9; // rdx
  int v10; // ecx
  _QWORD *i; // rax
  LPVOID lpMem; // [rsp+68h] [rbp+38h] BYREF
  __int64 v14; // [rsp+70h] [rbp+40h] BYREF
  __int64 v15; // [rsp+78h] [rbp+48h] BYREF

  v1 = 0;
  if ( a1 )
  {
    if ( (unsigned int)(a1 - 1) > 1 )
    {
      v1 = 22;
      *(_DWORD *)sub_140012138() = 22;
      invalid_parameter_noinfo();
      return v1;
    }
    _acrt_initialize_multibyte();
    sub_140020A80(0i64, &unk_140041660, 260i64);
    LODWORD(v3) = qword_1400417E8;
    qword_1400417C8 = (__int64)&unk_140041660;
    if ( !qword_1400417E8 || !*(_BYTE *)qword_1400417E8 )
      v3 = &unk_140041660;
    v14 = 0i64;
    v15 = 0i64;
    parse_command_line<char>((_DWORD)v3, 0, 0, (unsigned int)&v14, (__int64)&v15);
    v4 = v14;
    v5 = sub_1400165A4(v14, v15, 1i64);
    v6 = (void *)v5;
    if ( v5 )
    {
      parse_command_line<char>((_DWORD)v3, v5, v5 + 8 * v4, (unsigned int)&v14, (__int64)&v15);
      if ( a1 != 1 )
      {
        lpMem = 0i64;
        v8 = sub_140020A78(v6, &lpMem);
        if ( v8 )
        {
          sub_140018D90(lpMem);
          lpMem = 0i64;
          sub_140018D90(v6);
          return v8;
        }
        v9 = lpMem;
        v10 = 0;
        for ( i = lpMem; *i; ++v10 )
          ++i;
        dword_1400417D0 = v10;
        lpMem = 0i64;
        qword_1400417D8 = v9;
        sub_140018D90(0i64);
        v7 = v6;
        lpMem = 0i64;
LABEL_17:
        sub_140018D90(v7);
        return v1;
      }
      qword_1400417D8 = v6;
      dword_1400417D0 = v14 - 1;
    }
    else
    {
      v1 = 12;
      *(_DWORD *)sub_140012138() = 12;
    }
    v7 = 0i64;
    goto LABEL_17;
  }
  return v1;
}


// --- Function: sub_140016784 ---
__int64 sub_140016784()
{
  unsigned int v0; // edi
  __int64 v2; // rax
  void *v3; // rbx
  void *v4; // rax

  v0 = 0;
  if ( Block )
    return 0i64;
  _acrt_initialize_multibyte();
  v2 = sub_140021778();
  v3 = (void *)v2;
  if ( v2 )
  {
    v4 = (void *)sub_1400167F8(v2);
    if ( v4 )
    {
      qword_140041780 = (__int64)v4;
      Block = v4;
    }
    else
    {
      v0 = -1;
    }
    sub_140018D90(0i64);
    sub_140018D90(v3);
    return v0;
  }
  else
  {
    sub_140018D90(0i64);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_1400167F8 ---
void *__fastcall sub_1400167F8(char *a1)
{
  __int64 v2; // rcx
  char *v3; // r8
  char i; // dl
  __int64 v5; // rax
  __int64 v6; // rax
  void *v7; // rax
  void *v8; // rbx
  _QWORD *v10; // r14
  __int64 v11; // rbp
  size_t v12; // rbp
  void *v13; // rax
  void *v14; // rdi

  v2 = 0i64;
  v3 = a1;
  for ( i = *a1; i; i = *v3 )
  {
    v5 = v2 + 1;
    if ( i == 61 )
      v5 = v2;
    v2 = v5;
    v6 = -1i64;
    do
      ++v6;
    while ( v3[v6] );
    v3 += v6 + 1;
  }
  v7 = calloc_base(v2 + 1, 8ui64);
  v8 = v7;
  if ( !v7 )
    goto LABEL_9;
  v10 = v7;
  while ( 1 )
  {
    if ( !*a1 )
    {
      sub_140018D90(0i64);
      return v8;
    }
    v11 = -1i64;
    do
      ++v11;
    while ( a1[v11] );
    v12 = v11 + 1;
    if ( *a1 != 61 )
      break;
LABEL_17:
    a1 += v12;
  }
  v13 = calloc_base(v12, 1ui64);
  v14 = v13;
  if ( v13 )
  {
    if ( (unsigned int)sub_140018BA0(v13, v12, a1) )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    *v10++ = v14;
    sub_140018D90(0i64);
    goto LABEL_17;
  }
  unknown_libname_28(v8);
  sub_140018D90(0i64);
LABEL_9:
  sub_140018D90(0i64);
  return 0i64;
}


// --- Function: sub_140016950 ---
__int64 sub_140016950()
{
  __int64 *v0; // rdi
  __int64 result; // rax
  int v2; // esi
  void *v3; // rax
  void *v4; // rbx
  int v5; // eax
  void *v6; // rcx

  v0 = (__int64 *)qword_140041770;
  if ( !qword_140041770 )
    return 0xFFFFFFFFi64;
  while ( 1 )
  {
    result = *v0;
    if ( !*v0 )
      return result;
    v2 = sub_14001FD78(0, 0, result, -1, 0, 0, 0i64, 0i64);
    if ( !v2 )
      return 0xFFFFFFFFi64;
    v3 = calloc_base(v2, 1ui64);
    v4 = v3;
    if ( !v3 )
    {
      v6 = 0i64;
LABEL_10:
      sub_140018D90(v6);
      return 0xFFFFFFFFi64;
    }
    v5 = sub_14001FD78(0, 0, *v0, -1, (_DWORD)v3, v2, 0i64, 0i64);
    v6 = v4;
    if ( !v5 )
      goto LABEL_10;
    sub_140021CC8(v4);
    sub_140018D90(0i64);
    ++v0;
  }
}


// --- Function: sub_140016A30 ---
__int64 __fastcall sub_140016A30(void **a1)
{
  void *v1; // rcx
  __int64 result; // rax

  v1 = *a1;
  if ( v1 != (void *)qword_140041780 )
    return unknown_libname_28(v1);
  return result;
}


// --- Function: sub_140016A4C ---
__int64 __fastcall sub_140016A4C(void **a1)
{
  void *v1; // rcx
  __int64 result; // rax

  v1 = *a1;
  if ( v1 != (void *)qword_140041778 )
    return unknown_libname_28(v1);
  return result;
}


// --- Function: sub_140016AA4 ---
__int64 sub_140016AA4()
{
  sub_140016A30(&Block);
  sub_140016A4C((void **)&qword_140041770);
  unknown_libname_28((LPVOID)qword_140041780);
  return unknown_libname_28((LPVOID)qword_140041778);
}


// --- Function: sub_140016B38 ---
// attributes: thunk
__int64 sub_140016B38()
{
  return sub_140016784();
}


// --- Function: sub_140016BB8 ---
__int64 __fastcall sub_140016BB8(_QWORD **a1)
{
  _QWORD *v2; // rdx
  uintptr_t v3; // r10
  _BYTE *v4; // rsi
  uintptr_t *v5; // r9
  char *v6; // rbx
  unsigned __int64 v7; // rbx
  __int64 v8; // rdi
  size_t v9; // rdi
  char *v10; // r14
  unsigned __int64 v11; // rcx
  __int64 result; // rax

  v2 = (_QWORD *)**a1;
  if ( v2 )
  {
    v3 = _security_cookie;
    v4 = (_BYTE *)__ROR8__(*v2 ^ _security_cookie, _security_cookie & 0x3F);
    v5 = (uintptr_t *)__ROR8__(v2[1] ^ _security_cookie, _security_cookie & 0x3F);
    v6 = (char *)__ROR8__(v2[2] ^ _security_cookie, _security_cookie & 0x3F);
    if ( v5 != (uintptr_t *)v6 )
    {
LABEL_14:
      *v5 = v3 ^ __ROR8__(*a1[1], 64 - ((unsigned __int8)v3 & 0x3Fu));
      *(_QWORD *)**a1 = _security_cookie ^ __ROR8__(v4, 64 - ((unsigned __int8)_security_cookie & 0x3Fu));
      *(_QWORD *)(**a1 + 8i64) = _security_cookie ^ __ROR8__(v5 + 1, 64 - ((unsigned __int8)_security_cookie & 0x3Fu));
      result = 0i64;
      *(_QWORD *)(**a1 + 16i64) = _security_cookie ^ __ROR8__(v6, 64 - ((unsigned __int8)_security_cookie & 0x3Fu));
      return result;
    }
    v7 = (v6 - v4) >> 3;
    v8 = v7;
    if ( v7 > 0x200 )
      v8 = 512i64;
    v9 = v7 + v8;
    if ( !v9 )
      v9 = 32i64;
    if ( v9 >= v7 && (v10 = (char *)recalloc_base(v4, v9, 8ui64), sub_140018D90(0i64), v10)
      || (v9 = v7 + 4, v10 = (char *)recalloc_base(v4, v7 + 4, 8ui64), sub_140018D90(0i64), v10) )
    {
      v3 = _security_cookie;
      v5 = (uintptr_t *)&v10[8 * v7];
      v6 = &v10[8 * v9];
      v4 = v10;
      v11 = (unsigned __int64)(v6 - (char *)v5 + 7) >> 3;
      if ( v5 > (uintptr_t *)v6 )
        v11 = 0i64;
      if ( v11 )
      {
        memset64(v5, _security_cookie, v11);
        v3 = _security_cookie;
      }
      goto LABEL_14;
    }
  }
  return 0xFFFFFFFFi64;
}


// --- Function: sub_140016D68 ---
__int64 __fastcall sub_140016D68(_QWORD **a1)
{
  _QWORD *v2; // rdx
  uintptr_t v4; // r8
  uintptr_t *v5; // rdi
  uintptr_t *v6; // rbx
  uintptr_t v7; // r14
  char v8; // cl
  uintptr_t *v9; // r15
  uintptr_t *v10; // rbp
  uintptr_t v11; // rax
  _QWORD *v12; // rdx
  char *v13; // r9
  uintptr_t *v14; // rax

  v2 = (_QWORD *)**a1;
  if ( !v2 )
    return 0xFFFFFFFFi64;
  v4 = _security_cookie;
  v5 = (uintptr_t *)__ROR8__(*v2 ^ _security_cookie, _security_cookie & 0x3F);
  v6 = (uintptr_t *)__ROR8__(v2[1] ^ _security_cookie, _security_cookie & 0x3F);
  if ( (unsigned __int64)v5 - 1 <= 0xFFFFFFFFFFFFFFFDui64 )
  {
    v7 = _security_cookie;
    v8 = _security_cookie & 0x3F;
    v9 = v5;
    v10 = v6;
    while ( --v6 >= v5 )
    {
      v11 = *v6;
      if ( *v6 != v7 )
      {
        *v6 = v7;
        ((void (*)(void))__ROR8__(v4 ^ v11, v8))();
        v4 = _security_cookie;
        v8 = _security_cookie & 0x3F;
        v12 = (_QWORD *)**a1;
        v13 = (char *)__ROR8__(*v12 ^ _security_cookie, _security_cookie & 0x3F);
        v14 = (uintptr_t *)__ROR8__(v12[1] ^ _security_cookie, _security_cookie & 0x3F);
        if ( v13 != (char *)v9 || v14 != v10 )
        {
          v9 = (uintptr_t *)v13;
          v5 = (uintptr_t *)v13;
          v10 = v14;
          v6 = v14;
        }
      }
    }
    if ( v5 != (uintptr_t *)-1i64 )
    {
      sub_140018D90(v5);
      v4 = _security_cookie;
    }
    *(_QWORD *)**a1 = v4;
    *(_QWORD *)(**a1 + 8i64) = v4;
    *(_QWORD *)(**a1 + 16i64) = v4;
  }
  return 0i64;
}


// --- Function: sub_140016E80 ---
int __fastcall sub_140016E80(_onexit_t Function)
{
  return register_onexit_function(&stru_140041788, Function);
}


// --- Function: sub_140016E90 ---
__int64 __fastcall sub_140016E90(__int64 a1)
{
  __int64 v2; // [rsp+20h] [rbp-18h] BYREF
  __int64 v3; // [rsp+40h] [rbp+8h] BYREF
  __int64 v4; // [rsp+48h] [rbp+10h] BYREF
  int v5; // [rsp+50h] [rbp+18h] BYREF
  int v6; // [rsp+58h] [rbp+20h] BYREF

  v3 = a1;
  v5 = 2;
  v6 = 2;
  return __crt_seh_guarded_call<int>::operator()<_lambda_b8c45f8f788dd370798f47cfe8ac3a86_,_lambda_4e60a939b0d047cfe11ddc22648dfba9_ &,_lambda_332c3edc96d0294ec56c57d38c1cdfd5_>(
           &v4,
           &v6,
           &v2,
           &v5,
           &v3,
           -2i64);
}


// --- Function: sub_140016ED4 ---
__int64 __fastcall sub_140016ED4(uintptr_t *a1)
{
  uintptr_t v2; // rax

  if ( !a1 )
    return 0xFFFFFFFFi64;
  if ( *a1 == a1[2] )
  {
    v2 = _security_cookie;
    *a1 = _security_cookie;
    a1[1] = v2;
    a1[2] = v2;
  }
  return 0i64;
}


// --- Function: sub_140016F8C ---
char sub_140016F8C()
{
  __int64 v0; // rbx

  v0 = _security_cookie;
  sub_14000FCD8(_security_cookie);
  sub_140015EB0(v0);
  _acrt_initialize_signal_handlers(v0);
  sub_1400170F0(v0);
  sub_140016368(v0);
  return 1;
}


// --- Function: sub_140016FCC ---
__vcrt_bool sub_140016FCC()
{
  return _vcrt_uninitialize(0);
}


// --- Function: sub_140017070 ---
__int64 sub_140017070()
{
  return sub_140021DE8(&off_1400323A0, &unk_1400324A0);
}


// --- Function: sub_1400170BC ---
__int64 sub_1400170BC()
{
  return (unsigned int)dword_1400417B8;
}


// --- Function: sub_1400170C4 ---
void __fastcall sub_1400170C4(int a1)
{
  dword_1400417B8 = a1;
}


// --- Function: sub_1400170D0 ---
bool sub_1400170D0()
{
  return __ROR8__(_security_cookie ^ qword_1400417C0, _security_cookie & 0x3F) != 0i64;
}


// --- Function: sub_1400170F0 ---
void __fastcall sub_1400170F0(__int64 a1)
{
  qword_1400417C0 = a1;
}


// --- Function: sub_140017100 ---
__int64 __fastcall sub_140017100(__int64 a1)
{
  __int64 (__fastcall *v1)(__int64); // rdx

  v1 = (__int64 (__fastcall *)(__int64))__ROR8__(_security_cookie ^ qword_1400417C0, _security_cookie & 0x3F);
  if ( v1 )
    return v1(a1);
  else
    return 0i64;
}


// --- Function: sub_140017130 ---
uintptr_t __fastcall sub_140017130(__int64 a1)
{
  uintptr_t result; // rax

  result = _security_cookie & 0x3F;
  qword_1400417C0 = _security_cookie ^ __ROR8__(a1, 64 - (unsigned __int8)result);
  return result;
}


// --- Function: sub_140017154 ---
void __fastcall sub_140017154(void (**a1)(void), void (**a2)(void))
{
  void (**v3)(void); // rbx

  if ( a1 != a2 )
  {
    v3 = a1;
    do
    {
      if ( *v3 )
        (*v3)();
      ++v3;
    }
    while ( v3 != a2 );
  }
}


// --- Function: sub_14001718C ---
__int64 __fastcall sub_14001718C(__int64 (**a1)(void), __int64 (**a2)(void))
{
  __int64 (**v3)(void); // rbx
  __int64 result; // rax

  v3 = a1;
  if ( a1 == a2 )
    return 0i64;
  while ( 1 )
  {
    if ( *v3 )
    {
      result = (*v3)();
      if ( (_DWORD)result )
        break;
    }
    if ( ++v3 == a2 )
      return 0i64;
  }
  return result;
}


// --- Function: sub_140017230 ---
int *sub_140017230()
{
  return &dword_1400417D0;
}


// --- Function: sub_140017238 ---
LPVOID *sub_140017238()
{
  return &qword_1400417D8;
}


// --- Function: sub_140017418 ---
__int64 __fastcall sub_140017418(__int64 a1)
{
  void *v2; // rbx
  __int64 result; // rax
  __int64 v4[7]; // [rsp+20h] [rbp-38h] BYREF
  char v5; // [rsp+60h] [rbp+8h] BYREF
  int v6; // [rsp+68h] [rbp+10h] BYREF
  int v7; // [rsp+70h] [rbp+18h] BYREF

  v2 = calloc_base(1ui64, 0x158ui64);
  **(_QWORD **)a1 = v2;
  result = sub_140018D90(0i64);
  if ( v2 )
  {
    v4[0] = *(_QWORD *)a1;
    v4[1] = *(_QWORD *)(a1 + 8);
    v4[2] = *(_QWORD *)(a1 + 16);
    v4[3] = *(_QWORD *)(a1 + 24);
    v4[4] = *(_QWORD *)(a1 + 32);
    v6 = 4;
    v7 = 4;
    return ((__int64 (__fastcall *)(char *, int *, __int64 *, int *))__crt_seh_guarded_call<void>::operator()<_lambda_d67e8342c384adda8f857579ab50b2ae_,_lambda_30712929f77e709619002f448b6a9510_ &,_lambda_4525336fd7e478d965fb7ca7a337cad8_>)(
             &v5,
             &v7,
             v4,
             &v6);
  }
  return result;
}


// --- Function: sub_1400174A8 ---
__int64 __fastcall sub_1400174A8(__int64 a1, __int64 a2, __int64 a3)
{
  __int64 result; // rax

  if ( (unsigned int)sub_140021F40(*(_QWORD *)(a1 + 16) + 600i64, 85i64, a2, a3)
    || (result = sub_140021F40(*(_QWORD *)a1, *(_QWORD *)(a1 + 8), a2, a3), (_DWORD)result) )
  {
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  *(_BYTE *)(a1 + 24) = 1;
  return result;
}


// --- Function: sub_140017520 ---
void *__fastcall sub_140017520(_WORD *a1)
{
  unsigned __int64 v2; // rax
  unsigned __int64 v3; // rsi
  void *v4; // rax
  void *v5; // rbx

  if ( !a1 )
    return 0i64;
  v2 = sub_140015C60(a1, 0x55ui64);
  v3 = v2;
  if ( v2 >= 0x55 )
    return 0i64;
  v4 = malloc_base(2 * v2 + 2);
  v5 = v4;
  if ( !v4 )
    return 0i64;
  if ( (unsigned int)sub_140021F40(v4, v3 + 1, a1, v3 + 1) )
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  return v5;
}


// --- Function: sub_140017914 ---
__int64 __fastcall sub_140017914(char *a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, _DWORD *a6)
{
  __int64 v10; // rax
  char v11; // r14
  char *v12; // rsi
  char *v13; // r12
  __int64 v14; // rdi
  unsigned __int64 v15; // r15
  unsigned __int16 *v16; // rax
  int v17; // edx
  int v18; // ecx
  unsigned __int16 *v19; // rax
  int v20; // edx
  int v21; // ecx
  __vcrt_bool v22; // si
  bool v23; // zf
  _DWORD *v24; // rsi
  int v25; // eax
  unsigned __int16 v26; // ax
  __int64 v27; // r8
  char *v28; // rdx
  int v29; // edx
  int v30; // ecx
  int v31; // ecx
  unsigned __int16 v32; // ax
  __int64 v33; // rdx
  _DWORD *v34; // [rsp+30h] [rbp-D0h] BYREF
  _WORD *v35; // [rsp+38h] [rbp-C8h]
  __int64 v36; // [rsp+40h] [rbp-C0h] BYREF
  __int64 v37; // [rsp+48h] [rbp-B8h]
  __int64 v38; // [rsp+50h] [rbp-B0h]
  char v39; // [rsp+58h] [rbp-A8h]
  __int64 v40; // [rsp+60h] [rbp-A0h]
  _DWORD *v41; // [rsp+68h] [rbp-98h]
  __int64 v42; // [rsp+70h] [rbp-90h]
  __int64 v43; // [rsp+78h] [rbp-88h]
  char v44[256]; // [rsp+80h] [rbp-80h] BYREF
  unsigned __int16 v45; // [rsp+180h] [rbp+80h]
  unsigned __int16 v46; // [rsp+182h] [rbp+82h]
  unsigned __int16 v47; // [rsp+184h] [rbp+84h]
  __int16 v48; // [rsp+186h] [rbp+86h]
  __int64 v49; // [rsp+188h] [rbp+88h]
  _WORD v50[88]; // [rsp+1A0h] [rbp+A0h] BYREF

  v42 = a3;
  v43 = a2;
  v40 = a5;
  v41 = a6;
  if ( !a1 )
    return 0i64;
  if ( *(_WORD *)a1 == 67 && !*((_WORD *)a1 + 1) )
  {
    if ( !(unsigned int)sub_14001F460(a2, a3, L"C") )
    {
      *a6 = 0;
      return a2;
    }
LABEL_69:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  v10 = sub_140019FF4();
  v36 = a4;
  v37 = a5;
  v38 = v10 + 152;
  v11 = 0;
  v39 = 0;
  v34 = (_DWORD *)(v10 + 184);
  v12 = (char *)(v10 + 188);
  v35 = (_WORD *)(v10 + 188);
  v13 = (char *)(v10 + 450);
  if ( (unsigned int)sub_140021F40(a4, a5, v10 + 752, 85i64) )
    goto LABEL_69;
  v14 = -1i64;
  v15 = -1i64;
  do
    ++v15;
  while ( *(_WORD *)&a1[2 * v15] );
  if ( v15 < 0x83 )
  {
    v16 = (unsigned __int16 *)v13;
    do
    {
      v17 = *(unsigned __int16 *)((char *)v16 + a1 - v13);
      v18 = *v16 - v17;
      if ( v18 )
        break;
      ++v16;
    }
    while ( v17 );
    if ( !v18 )
      goto LABEL_67;
    v19 = (unsigned __int16 *)v12;
    do
    {
      v20 = *(unsigned __int16 *)((char *)v19 + a1 - v12);
      v21 = *v19 - v20;
      if ( v21 )
        break;
      ++v19;
    }
    while ( v20 );
    if ( !v21 )
    {
LABEL_67:
      v24 = v34;
      goto LABEL_68;
    }
  }
  sub_140029E10(v44, 0i64, 458i64);
  v22 = _vcrt_thread_attach();
  if ( (unsigned int)_lc_wcstolc(v44, a1) )
  {
    v24 = v34;
    goto LABEL_29;
  }
  v23 = !v22;
  v24 = v34;
  if ( v23 )
    v25 = sub_140024A7C(v44, v34, v44);
  else
    v25 = sub_14002401C(v44, v34, v44);
  if ( !v25 )
  {
LABEL_29:
    if ( (unsigned int)sub_14001938C(a1) )
    {
      LODWORD(v34) = 0;
      if ( !(unsigned int)sub_140019280(a1, 536875012i64, &v34, 2i64) || (v26 = (unsigned __int16)v34, !(_DWORD)v34) )
        v26 = -535;
      *v24 = v26;
      if ( (unsigned int)sub_140021F40(v13, 131i64, a1, v15 + 1) )
        goto LABEL_70;
      v27 = v15 + 1;
      v28 = a1;
      goto LABEL_61;
    }
    if ( !(unsigned __int8)sub_140018690(v44, a1) || !(unsigned int)sub_14001938C(v50) )
    {
LABEL_51:
      v13 = 0i64;
      goto LABEL_52;
    }
    if ( v45 )
    {
      v29 = v45 + 32;
      if ( (unsigned int)v45 - 65 > 0x19 )
        v29 = v45;
      if ( v29 != 117 )
        goto LABEL_50;
      v30 = v46 + 32;
      if ( (unsigned int)v46 - 65 > 0x19 )
        v30 = v46;
      if ( v30 != 116 )
        goto LABEL_50;
      v31 = v47 + 32;
      if ( (unsigned int)v47 - 65 > 0x19 )
        v31 = v47;
      if ( v31 != 102 || v48 != 56 || (_WORD)v49 )
      {
LABEL_50:
        if ( v48 != 45 || (_DWORD)v49 != 56 )
          goto LABEL_51;
      }
    }
    else
    {
      LODWORD(v34) = 0;
      if ( (unsigned int)sub_140019280(v50, 536875012i64, &v34, 2i64) )
      {
        v32 = (unsigned __int16)v34;
        if ( (_DWORD)v34 )
          goto LABEL_58;
      }
    }
    v32 = -535;
LABEL_58:
    *v24 = v32;
    if ( (unsigned int)sub_140021F40(v13, 131i64, a1, v15 + 1) )
      goto LABEL_70;
    do
      ++v14;
    while ( v50[v14] );
    v28 = (char *)v50;
    v27 = v14 + 1;
LABEL_61:
    sub_1400174A8((__int64)&v36, (__int64)v28, v27);
    v11 = v39;
    goto LABEL_62;
  }
  _lc_lctowcs(v13, 131i64, v44);
  do
    ++v14;
  while ( v50[v14] );
  v11 = 1;
  if ( (unsigned int)sub_140021F40(a4, v40, v50, v14 + 1) )
    goto LABEL_70;
LABEL_62:
  if ( !*(_WORD *)a1 || v15 >= 0x83 )
  {
    *v35 = 0;
    goto LABEL_68;
  }
  if ( (unsigned int)sub_140021F40(v35, 131i64, a1, v15 + 1) )
LABEL_70:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
LABEL_68:
  v33 = v42;
  *v41 = *v24;
  if ( (unsigned int)sub_14001F460(v43, v33, v13) )
    goto LABEL_69;
LABEL_52:
  if ( !v11 && (unsigned int)sub_140021F40(v38 + 600, 85i64, v36, v37) )
    goto LABEL_69;
  return (__int64)v13;
}


// --- Function: sub_140017D98 ---
void __fastcall sub_140017D98(__int64 a1, __int64 a2, int a3, __int64 a4)
{
  int v4; // ebx
  int *v5; // rdi
  int v8; // [rsp+80h] [rbp+18h] BYREF
  __int64 v9; // [rsp+88h] [rbp+20h]

  if ( a3 > 0 )
  {
    v8 = a3;
    v9 = a4;
    v4 = 0;
    v5 = &v8;
    do
    {
      v5 += 2;
      if ( (unsigned int)sub_140021EB0(a1, a2, *(_QWORD *)v5) )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      ++v4;
    }
    while ( v4 < v8 );
  }
}


// --- Function: sub_140017EA4 ---
_DWORD *__fastcall sub_140017EA4(__int64 a1)
{
  int v2; // edi
  _DWORD *result; // rax
  void *v4; // rsi
  __int64 v5; // r14
  char **v6; // r15
  __int64 *v7; // rbp
  unsigned __int16 *v8; // rax
  int v9; // ecx
  int v10; // er8
  int v11; // eax
  volatile signed __int32 *v12; // rcx
  volatile signed __int32 *v13; // rdx
  volatile signed __int32 *v14; // rcx
  volatile signed __int32 *v15; // rcx

  v2 = 1;
  result = malloc_base(0x6A6ui64);
  v4 = result;
  if ( result )
  {
    v5 = (__int64)(result + 1);
    *result = 1;
    *((_WORD *)result + 2) = 0;
    v6 = (char **)(a1 + 72);
    sub_140017D98((__int64)(result + 1), 849i64, 3, (__int64)L"LC_COLLATE");
    v7 = (__int64 *)&off_140032538;
    do
    {
      if ( (unsigned int)sub_140021EB0(v5, 849i64, L";") )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v8 = (unsigned __int16 *)*v6;
      do
      {
        v9 = *(unsigned __int16 *)((char *)v8 + v6[4] - *v6);
        v10 = *v8 - v9;
        if ( v10 )
          break;
        ++v8;
      }
      while ( v9 );
      v11 = 0;
      if ( !v10 )
        v11 = v2;
      v2 = v11;
      v7 += 3;
      v6 += 4;
      sub_140017D98(v5, 849i64, 3, *v7);
    }
    while ( (__int64)v7 < (__int64)&off_140032598 );
    if ( v2 )
    {
      sub_140018D90(v4);
      v14 = *(volatile signed __int32 **)(a1 + 56);
      if ( v14 && _InterlockedExchangeAdd(v14, 0xFFFFFFFF) == 1 )
        sub_140018D90(*(LPVOID *)(a1 + 56));
      v15 = *(volatile signed __int32 **)(a1 + 48);
      if ( v15 && _InterlockedExchangeAdd(v15, 0xFFFFFFFF) == 1 )
        sub_140018D90(*(LPVOID *)(a1 + 48));
      result = *(_DWORD **)(a1 + 104);
      *(_QWORD *)(a1 + 48) = 0i64;
      *(_QWORD *)(a1 + 32) = 0i64;
      *(_QWORD *)(a1 + 56) = 0i64;
      *(_QWORD *)(a1 + 40) = 0i64;
    }
    else
    {
      v12 = *(volatile signed __int32 **)(a1 + 56);
      if ( v12 && _InterlockedExchangeAdd(v12, 0xFFFFFFFF) == 1 )
        sub_140018D90(*(LPVOID *)(a1 + 56));
      v13 = *(volatile signed __int32 **)(a1 + 48);
      if ( v13 )
      {
        if ( _InterlockedExchangeAdd(v13, 0xFFFFFFFF) == 1 )
          sub_140018D90(*(LPVOID *)(a1 + 48));
      }
      *(_QWORD *)(a1 + 48) = 0i64;
      result = (_DWORD *)v5;
      *(_QWORD *)(a1 + 32) = 0i64;
      *(_QWORD *)(a1 + 56) = v4;
      *(_QWORD *)(a1 + 40) = v5;
    }
  }
  return result;
}


// --- Function: sub_140018090 ---
_DWORD *__fastcall sub_140018090(__int64 a1, __int64 a2, _WORD *a3)
{
  _WORD *v3; // rbx
  __int64 v4; // rdi
  _DWORD *result; // rax
  int v6; // ebp
  int v7; // esi
  _WORD *v8; // rax
  _WORD *v9; // r14
  __int64 v10; // rbp
  int v11; // er12
  wchar_t **v12; // r15
  __int64 v13; // rax
  _WORD *v14; // r14
  __int64 v15; // rax
  __int64 v16; // rbx
  _WORD *v17; // rbx
  int v18; // ebx
  _QWORD *v19; // r14
  __int16 *v20; // rax
  int v21; // er8
  int v22; // ecx
  int v23[4]; // [rsp+30h] [rbp-218h] BYREF
  __int16 v24[136]; // [rsp+40h] [rbp-208h] BYREF
  char v25[176]; // [rsp+150h] [rbp-F8h] BYREF

  v3 = a3;
  v4 = a1;
  if ( (_DWORD)a2 )
  {
    if ( a3 )
      return (_DWORD *)sub_140018328(a1, a2, a3);
    else
      return *(_DWORD **)(32i64 * (int)a2 + a1 + 40);
  }
  v6 = 1;
  v7 = 0;
  if ( !a3 )
    return sub_140017EA4(a1);
  if ( *a3 != 76 || a3[1] != 67 || a3[2] != 95 )
  {
    v23[0] = 0;
    result = (_DWORD *)sub_140017914((char *)a3, (__int64)v24, 131i64, (__int64)v25, 85i64, v23);
    if ( !result )
      return result;
    v18 = 0;
    v19 = (_QWORD *)(v4 + 40);
    do
    {
      if ( v18 )
      {
        v20 = v24;
        do
        {
          v21 = *(unsigned __int16 *)((char *)v20 + *v19 - (_QWORD)v24);
          v22 = (unsigned __int16)*v20 - v21;
          if ( v22 )
            break;
          ++v20;
        }
        while ( v21 );
        if ( !v22 || sub_140018328(v4, (unsigned int)v18, v24) )
          ++v7;
        else
          v6 = 0;
      }
      ++v18;
      v19 += 4;
    }
    while ( v18 <= 5 );
    if ( !v6 )
    {
LABEL_27:
      if ( !v7 )
        return 0i64;
    }
    a1 = v4;
    return sub_140017EA4(a1);
  }
  while ( 1 )
  {
    v8 = (_WORD *)sub_140023400(v3, L"=;");
    v9 = v8;
    if ( !v8 )
      return 0i64;
    v10 = v8 - v3;
    if ( !v10 || *v8 == 59 )
      return 0i64;
    v11 = 1;
    v12 = &off_140032538;
    do
    {
      if ( !(unsigned int)sub_140018CD0(*v12, v3, v10) )
      {
        v13 = -1i64;
        do
          ++v13;
        while ( (*v12)[v13] );
        if ( v10 == v13 )
          break;
      }
      ++v11;
      v12 += 3;
    }
    while ( (__int64)v12 <= (__int64)&off_140032598 );
    v14 = v9 + 1;
    v15 = sub_1400233A0(v14, L";");
    v16 = v15;
    if ( !v15 && *v14 != 59 )
      return 0i64;
    if ( v11 <= 5 )
    {
      if ( (unsigned int)sub_140021F40(v24, 131i64, v14, v15) )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      if ( (unsigned __int64)(2 * v16) >= 0x106 )
      {
        sub_14000A810();
        __debugbreak();
      }
      v24[v16] = 0;
      if ( sub_140018328(v4, (unsigned int)v11, v24) )
        ++v7;
    }
    v17 = &v14[v16];
    if ( *v17 )
    {
      v3 = v17 + 1;
      if ( *v3 )
        continue;
    }
    goto LABEL_27;
  }
}


// --- Function: sub_140018328 ---
__int64 __fastcall sub_140018328(int *a1, int a2, char *a3)
{
  __int64 v3; // r12
  __int64 v6; // r14
  __int16 *v7; // rcx
  __int64 v8; // r15
  __int64 result; // rax
  int v10; // er8
  int v11; // edx
  __int64 v12; // rsi
  _DWORD *v13; // rax
  _DWORD *v14; // r13
  bool v15; // zf
  void *v16; // rax
  int v17; // er8
  __int64 v18; // rdx
  __int64 v19; // rcx
  __int64 v20; // rax
  int StringTypeA; // eax
  unsigned int v22; // ecx
  WORD *v23; // rax
  int v24; // [rsp+40h] [rbp-C0h] BYREF
  int v25; // [rsp+44h] [rbp-BCh]
  void *v26; // [rsp+48h] [rbp-B8h]
  __int64 v27; // [rsp+50h] [rbp-B0h]
  __int16 v28[136]; // [rsp+60h] [rbp-A0h] BYREF
  _WORD v29[88]; // [rsp+170h] [rbp+70h] BYREF
  WORD Buf1[128]; // [rsp+220h] [rbp+120h] BYREF

  v3 = a2;
  v24 = 0;
  v6 = sub_140019FF4() + 712;
  if ( !sub_140017914(a3, (__int64)v28, 131i64, (__int64)v29, 85i64, &v24) )
    return 0i64;
  v7 = v28;
  v8 = 8 * v3;
  result = *(_QWORD *)&a1[8 * v3 + 10];
  do
  {
    v10 = *(unsigned __int16 *)((char *)v7 + *(_QWORD *)&a1[8 * v3 + 10] - (_QWORD)v28);
    v11 = (unsigned __int16)*v7 - v10;
    if ( v11 )
      break;
    ++v7;
  }
  while ( v10 );
  if ( v11 )
  {
    v12 = -1i64;
    do
      ++v12;
    while ( v28[v12] );
    v13 = malloc_base(2 * v12 + 6);
    v14 = v13;
    if ( !v13 )
      return 0i64;
    v26 = *(void **)&a1[v8 + 10];
    v27 = *(_QWORD *)&a1[2 * v3 + 74];
    v25 = a1[3];
    if ( (unsigned int)sub_14001F460(v13 + 1, v12 + 1, v28) )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    v15 = v28[0] == 67;
    *(_QWORD *)&a1[v8 + 10] = v14 + 1;
    if ( !v15 || v28[1] )
      v16 = sub_140017520(v29);
    else
      v16 = 0i64;
    *(_QWORD *)&a1[2 * v3 + 74] = v16;
    switch ( (_DWORD)v3 )
    {
      case 2:
        v17 = 0;
        a1[3] = v24;
        v18 = 0i64;
        v19 = *(_QWORD *)(v6 + 32);
        while ( a1[3] != *(_DWORD *)(v6 + 8 * v18) )
        {
          v20 = *(_QWORD *)(v6 + 8 * v18);
          ++v17;
          *(_QWORD *)(v6 + 8 * v18++) = v19;
          v19 = v20;
          if ( v18 >= 5 )
            goto LABEL_21;
        }
        if ( v17 )
        {
          *(_QWORD *)v6 = *(_QWORD *)(v6 + 8i64 * v17);
          *(_QWORD *)(v6 + 8i64 * v17) = v19;
        }
LABEL_21:
        if ( v17 == 5 )
        {
          StringTypeA = _acrt_GetStringTypeA(0i64, 1u, Buf1, a1[3], 1);
          v22 = 0;
          if ( StringTypeA )
          {
            v23 = Buf1;
            do
            {
              ++v22;
              *v23++ &= 0x1FFu;
            }
            while ( v22 < 0x7F );
            v22 = memcmp(Buf1, Buf2, 0xFEui64) == 0;
          }
          *(_DWORD *)(v6 + 4) = v22;
          *(_DWORD *)v6 = a1[3];
        }
        a1[7] = *(_DWORD *)(v6 + 4);
        break;
      case 1:
        a1[5] = v24;
        break;
      case 5:
        a1[6] = v24;
        break;
    }
    if ( ((unsigned int (__fastcall *)(int *))*(&funcs_140018586 + 3 * v3))(a1) )
    {
      *(_QWORD *)&a1[8 * v3 + 10] = v26;
      sub_140018D90(*(LPVOID *)&a1[2 * v3 + 74]);
      *(_QWORD *)&a1[2 * v3 + 74] = v27;
      sub_140018D90(v14);
      a1[3] = v25;
      return 0i64;
    }
    if ( v26 != &unk_14003F468
      && _InterlockedExchangeAdd(*(volatile signed __int32 **)&a1[8 * v3 + 14], 0xFFFFFFFF) == 1 )
    {
      sub_140018D90(*(LPVOID *)&a1[8 * v3 + 14]);
      sub_140018D90(*(LPVOID *)&a1[8 * v3 + 12]);
      sub_140018D90(*(LPVOID *)&a1[2 * v3 + 74]);
      *(_QWORD *)&a1[8 * v3 + 10] = 0i64;
      *(_QWORD *)&a1[2 * v3 + 74] = 0i64;
    }
    *v14 = 1;
    *(_QWORD *)&a1[8 * v3 + 14] = v14;
    return *(_QWORD *)&a1[8 * v3 + 10];
  }
  return result;
}


// --- Function: sub_140018690 ---
char __fastcall sub_140018690(__int64 a1, unsigned __int16 *a2)
{
  char *v4; // r12
  unsigned __int64 v5; // rdi
  char v6; // si
  int i; // er15
  __int64 v8; // rax
  unsigned __int16 *v9; // r14
  int v10; // eax
  unsigned __int64 v11; // rdi
  unsigned __int64 v12; // rdi
  unsigned __int64 v13; // rdi
  char *v14; // rdx
  char v16[8]; // [rsp+20h] [rbp-49h] BYREF
  char v17; // [rsp+28h] [rbp-41h] BYREF
  char v18[24]; // [rsp+38h] [rbp-31h] BYREF
  char v19[24]; // [rsp+50h] [rbp-19h] BYREF
  char v20; // [rsp+68h] [rbp-1h] BYREF

  sub_140029E10(a1, 0i64, 458i64);
  v4 = &v17;
  v5 = 0i64;
  v6 = 1;
LABEL_2:
  while ( 2 )
  {
    for ( i = 0; ; i = 2 )
    {
      if ( v5 >= 4 )
        return 0;
      if ( i == 2 )
      {
        v8 = -1i64;
        do
          ++v8;
        while ( a2[v8] );
      }
      else
      {
        v8 = sub_1400233A0(a2, L"-_.");
      }
      *((_QWORD *)v4 - 1) = a2;
      ++v5;
      v9 = &a2[v8];
      *(_QWORD *)v4 = v8;
      v10 = *v9;
      a2 = v9 + 1;
      *((_DWORD *)v4 + 2) = i;
      v4 += 24;
      if ( !v10 )
        goto LABEL_12;
      if ( v10 == 45 )
        goto LABEL_2;
      if ( v10 != 46 )
        break;
    }
    if ( v10 == 95 )
      continue;
    break;
  }
LABEL_12:
  v11 = v5 - 1;
  if ( !v11 )
    return sub_1400188D4(a1, v16);
  v12 = v11 - 1;
  if ( !v12 )
  {
    if ( !(unsigned __int8)sub_1400188D4(a1, v16) )
      return 0;
    if ( (unsigned __int8)sub_140018A54(a1, v18) || (unsigned __int8)sub_140018960(a1, v18) )
      return v6;
    v14 = v18;
LABEL_31:
    if ( (unsigned __int8)sub_14001888C(a1, v14) )
      return v6;
    return 0;
  }
  v13 = v12 - 1;
  if ( !v13 )
  {
    if ( !(unsigned __int8)sub_1400188D4(a1, v16) )
      return 0;
    if ( (unsigned __int8)sub_140018A54(a1, v18)
      && ((unsigned __int8)sub_140018960(a1, v19) || (unsigned __int8)sub_14001888C(a1, v19)) )
    {
      return v6;
    }
    if ( !(unsigned __int8)sub_140018960(a1, v18) )
      return 0;
    v14 = v19;
    goto LABEL_31;
  }
  if ( v13 == 1 )
  {
    if ( !(unsigned __int8)sub_1400188D4(a1, v16)
      || !(unsigned __int8)sub_140018A54(a1, v18)
      || !(unsigned __int8)sub_140018960(a1, v19) )
    {
      return 0;
    }
    v14 = &v20;
    goto LABEL_31;
  }
  return 0;
}


// --- Function: sub_14001888C ---
char __fastcall sub_14001888C(__int64 a1, __int64 a2)
{
  if ( *(_DWORD *)(a2 + 16) != 2 )
    return 0;
  if ( (unsigned int)sub_140021F40(a1 + 256, 16i64, *(_QWORD *)a2, *(_QWORD *)(a2 + 8)) )
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  return 1;
}


// --- Function: sub_1400188D4 ---
char __fastcall sub_1400188D4(__int64 a1, _QWORD *a2)
{
  if ( *((_DWORD *)a2 + 4) || (unsigned __int64)(a2[1] - 2i64) > 1 || !(unsigned __int8)sub_140018AE4(*a2) )
    return 0;
  if ( (unsigned int)sub_140021F40(a1, 64i64, *a2, a2[1]) || (unsigned int)sub_140021F40(a1 + 288, 85i64, *a2, a2[1]) )
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  return 1;
}


// --- Function: sub_140018960 ---
char __fastcall sub_140018960(__int64 a1, _QWORD *a2)
{
  __int64 v4; // r14
  __int64 v5; // rdi
  __int64 v6; // rsi
  const unsigned __int16 *v7; // rax

  if ( *((_DWORD *)a2 + 4) )
    return 0;
  if ( a2[1] != 2i64 || !(unsigned __int8)sub_140018AE4(*a2) )
  {
    if ( a2[1] == 3i64 )
    {
      v4 = *a2;
      v5 = 0i64;
      while ( 1 )
      {
        v6 = *(unsigned __int16 *)(v4 + 2 * v5);
        v7 = _pctype_func();
        if ( (unsigned __int16)v6 > 0xFFu || (v7[v6] & 4) == 0 )
          break;
        if ( (unsigned __int64)++v5 >= 3 )
          goto LABEL_9;
      }
    }
    return 0;
  }
LABEL_9:
  if ( (unsigned int)sub_140021F40(a1 + 128, 64i64, *a2, a2[1])
    || (unsigned int)sub_140023260(a1 + 288, 85i64, &unk_14002FC08, 1i64)
    || (unsigned int)sub_140023260(a1 + 288, 85i64, *a2, a2[1]) )
  {
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  return 1;
}


// --- Function: sub_140018A54 ---
char __fastcall sub_140018A54(__int64 a1, _QWORD *a2)
{
  if ( *((_DWORD *)a2 + 4) || a2[1] != 4i64 || !(unsigned __int8)sub_140018AE4(*a2) )
    return 0;
  if ( (unsigned int)sub_140023260(a1 + 288, 85i64, &unk_14002FC08, 1i64)
    || (unsigned int)sub_140023260(a1 + 288, 85i64, *a2, a2[1]) )
  {
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  return 1;
}


// --- Function: sub_140018AE4 ---
char __fastcall sub_140018AE4(__int64 a1, unsigned __int64 a2)
{
  __int64 v2; // rbx
  __int64 v5; // rsi
  const unsigned __int16 *v6; // rdx

  v2 = 0i64;
  if ( !a2 )
    return 1;
  while ( 1 )
  {
    v5 = *(unsigned __int16 *)(a1 + 2 * v2);
    v6 = _pctype_func();
    if ( (unsigned __int16)v5 > 0xFFu || (v6[v5] & 0x103) == 0 )
      break;
    if ( ++v2 >= a2 )
      return 1;
  }
  return 0;
}


// --- Function: sub_140018B50 ---
__int64 sub_140018B50()
{
  return (unsigned int)dword_1400417FC;
}


// --- Function: sub_140018B8C ---
void *sub_140018B8C()
{
  return &unk_140041800;
}


// --- Function: sub_140018BA0 ---
__int64 __fastcall sub_140018BA0(_BYTE *a1, __int64 a2, __int64 a3)
{
  _BYTE *v3; // r9
  __int64 v5; // r8
  char v6; // al

  v3 = a1;
  if ( !a1 || !a2 )
    goto LABEL_5;
  if ( !a3 )
  {
    *a1 = 0;
LABEL_5:
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 22i64;
  }
  v5 = a3 - (_QWORD)a1;
  while ( 1 )
  {
    v6 = a1[v5];
    *a1++ = v6;
    if ( !v6 )
      break;
    if ( !--a2 )
    {
      *v3 = 0;
      *(_DWORD *)sub_140012138() = 34;
      invalid_parameter_noinfo();
      return 34i64;
    }
  }
  return 0i64;
}


// --- Function: sub_140018C20 ---
__int64 __fastcall sub_140018C20(__int16 *a1)
{
  unsigned int v1; // edi
  int v2; // ebx
  int v3; // ebx
  __int16 *v5[2]; // [rsp+20h] [rbp-50h] BYREF
  __int64 v6[2]; // [rsp+30h] [rbp-40h] BYREF
  char v7; // [rsp+40h] [rbp-30h]
  __int128 v8; // [rsp+48h] [rbp-28h]
  char v9; // [rsp+58h] [rbp-18h]
  int v10; // [rsp+5Ch] [rbp-14h]
  char v11; // [rsp+60h] [rbp-10h]
  int v12; // [rsp+64h] [rbp-Ch]
  char v13; // [rsp+68h] [rbp-8h]

  v6[0] = 0i64;
  v7 = 0;
  v9 = 0;
  v11 = 0;
  v13 = 0;
  if ( !dword_1400417F8 )
  {
    v9 = 1;
    v8 = *(_OWORD *)&off_14003F458;
  }
  v5[1] = 0i64;
  v5[0] = a1;
  v1 = sub_140012438((__int64)v6, v5, 0xAu, 1);
  if ( v9 == 2 )
    *(_DWORD *)(v6[0] + 936) &= ~2u;
  if ( v11 )
  {
    v2 = v10;
    *(_DWORD *)(sub_14000FA48((__int64)v6) + 32) = v2;
  }
  if ( v13 )
  {
    v3 = v12;
    *(_DWORD *)(sub_14000FA48((__int64)v6) + 36) = v3;
  }
  return v1;
}


// --- Function: sub_140018CD0 ---
__int64 __fastcall sub_140018CD0(_WORD *a1, _WORD *a2, __int64 a3)
{
  __int64 i; // r8

  if ( !a3 )
    return 0i64;
  for ( i = a3 - 1; i; --i )
  {
    if ( !*a1 )
      break;
    if ( *a1 != *a2 )
      break;
    ++a1;
    ++a2;
  }
  return (unsigned __int16)*a1 - (unsigned int)(unsigned __int16)*a2;
}


// --- Function: sub_140018D90 ---
void __fastcall sub_140018D90(LPVOID lpMem)
{
  unsigned int LastError; // eax
  int v2; // ebx

  if ( lpMem )
  {
    if ( !HeapFree(hHeap, 0, lpMem) )
    {
      LastError = GetLastError();
      v2 = sub_140011FF8(LastError);
      *(_DWORD *)sub_140012138() = v2;
    }
  }
}


// --- Function: LocaleEnumProc ---
__int64 __fastcall LocaleEnumProc(LPWSTR a1)
{
  return ((__int64 (__fastcall *)(LPWSTR, _QWORD, _QWORD))qword_1400418C8)(a1, 0i64, 0i64);
}


// --- Function: sub_140018DFC ---
__int64 __fastcall sub_140018DFC(__int64 a1, unsigned int *a2, __int64 **a3, unsigned int *a4)
{
  _vcrt_lock(*a2);
  qword_1400418C8 = **a3;
  LODWORD(a3) = EnumSystemLocalesW((LOCALE_ENUMPROCW)LocaleEnumProc, 1u);
  qword_1400418C8 = 0i64;
  _vcrt_unlock(*a4);
  return (unsigned int)a3;
}


// --- Function: sub_140018E58 ---
__int64 sub_140018E58()
{
  if ( qword_140045008 == -1 )
    return 0i64;
  if ( qword_140045008 )
    return qword_140045008;
  return sub_140018E90(1i64, "CompareStringEx", "\b", "CompareStringEx");
}


// --- Function: sub_140018E90 ---
FARPROC __fastcall sub_140018E90(unsigned int a1, const CHAR *a2, unsigned int *a3, unsigned int *a4)
{
  __int64 v4; // r12
  unsigned int *v6; // rsi
  __int64 v8; // rdi
  HMODULE Library; // rbx
  WCHAR *v10; // rbp
  FARPROC ProcAddress; // rbx
  __int64 v12; // rax
  DWORD flOldProtect; // [rsp+60h] [rbp+18h] BYREF

  v4 = a1;
  v6 = a3;
  if ( a3 == a4 )
  {
LABEL_12:
    ProcAddress = 0i64;
    goto LABEL_13;
  }
  while ( 1 )
  {
    v8 = *v6;
    Library = (HMODULE)qword_140041810[v8];
    if ( !Library )
      break;
    if ( Library != (HMODULE)-1i64 )
      goto LABEL_20;
LABEL_11:
    if ( ++v6 == a4 )
      goto LABEL_12;
  }
  v10 = off_140032660[v8];
  Library = LoadLibraryExW(v10, 0i64, 0x800u);
  if ( !Library
    && (GetLastError() != 87
     || !(unsigned int)sub_140018CD0(v10, L"api-ms-", 7i64)
     || !(unsigned int)sub_140018CD0(v10, L"ext-ms-", 7i64)
     || (Library = LoadLibraryExW(v10, 0i64, 0)) == 0i64) )
  {
    _InterlockedExchange64(&qword_140041810[v8], -1i64);
    goto LABEL_11;
  }
  if ( _InterlockedExchange64(&qword_140041810[v8], (__int64)Library) )
    FreeLibrary(Library);
LABEL_20:
  ProcAddress = GetProcAddress(Library, a2);
LABEL_13:
  _vcrt_lock(14i64);
  flOldProtect = 0;
  if ( !VirtualProtect(qword_140045000, 0x100ui64, 4u, &flOldProtect) )
    goto LABEL_21;
  v12 = (__int64)ProcAddress;
  if ( !ProcAddress )
    v12 = -1i64;
  _InterlockedExchange64(&qword_140045000[v4], v12);
  if ( !VirtualProtect(qword_140045000, 0x100ui64, 2u, &flOldProtect) )
LABEL_21:
    abort();
  _vcrt_unlock(14i64);
  return ProcAddress;
}


// --- Function: sub_140019044 ---
__int64 __fastcall sub_140019044(__int64 a1)
{
  FARPROC v1; // rax

  v1 = (FARPROC)qword_1400450D0;
  if ( qword_1400450D0 != -1
    && (qword_1400450D0
     || (v1 = sub_140018E90(
                0x1Au,
                "AppPolicyGetProcessTerminationMethod",
                &dword_140032D94,
                (unsigned int *)"AppPolicyGetProcessTerminationMethod")) != 0i64) )
  {
    return ((__int64 (__fastcall *)(__int64, __int64))v1)(-6i64, a1);
  }
  else
  {
    return 3221226021i64;
  }
}


// --- Function: sub_1400190A0 ---
__int64 sub_1400190A0()
{
  __int64 (*v0)(void); // rax

  v0 = (__int64 (*)(void))qword_140045000[0];
  if ( qword_140045000[0] != -1
    && (qword_140045000[0] || (v0 = sub_140018E90(0, "AreFileApisANSI", &dword_140032C48, &dword_140032C4C)) != 0i64) )
  {
    return v0();
  }
  else
  {
    return 1i64;
  }
}


// --- Function: sub_1400190EC ---
int __fastcall sub_1400190EC(
        __int64 a1,
        DWORD a2,
        const WCHAR *a3,
        unsigned int a4,
        const WCHAR *lpString2,
        int cchCount2,
        __int64 a7,
        __int64 a8,
        __int64 a9)
{
  __int64 (__fastcall *v13)(__int64, _QWORD, const WCHAR *, _QWORD, const WCHAR *, int, __int64, __int64, __int64); // rax
  LCID v15; // eax

  v13 = (__int64 (__fastcall *)(__int64, _QWORD, const WCHAR *, _QWORD, const WCHAR *, int, __int64, __int64, __int64))sub_140018E58();
  if ( v13 )
    return v13(a1, a2, a3, a4, lpString2, cchCount2, a7, a8, a9);
  v15 = sub_140019570(a1, 0i64);
  return CompareStringW(v15, a2, a3, a4, lpString2, cchCount2);
}


// --- Function: sub_1400191B0 ---
__int64 __fastcall sub_1400191B0(__int64 a1, unsigned int a2, __int64 a3, __int64 a4)
{
  FARPROC v4; // rax
  char v9[4]; // [rsp+30h] [rbp-28h] BYREF
  unsigned int v10; // [rsp+34h] [rbp-24h] BYREF
  unsigned int v11; // [rsp+38h] [rbp-20h] BYREF
  __int64 *v12; // [rsp+40h] [rbp-18h] BYREF
  __int64 v13; // [rsp+60h] [rbp+8h] BYREF

  v13 = a1;
  v4 = (FARPROC)qword_140045010;
  if ( qword_140045010 != -1 )
  {
    if ( qword_140045010 )
      return ((__int64 (__fastcall *)(__int64, _QWORD, __int64, __int64))v4)(v13, a2, a3, a4);
    v4 = sub_140018E90(2u, "EnumSystemLocalesEx", (unsigned int *)&unk_140032C78, (unsigned int *)"EnumSystemLocalesEx");
    if ( v4 )
      return ((__int64 (__fastcall *)(__int64, _QWORD, __int64, __int64))v4)(v13, a2, a3, a4);
  }
  v12 = &v13;
  v10 = 4;
  v11 = 4;
  return sub_140018DFC((__int64)v9, &v11, &v12, &v10);
}


// --- Function: FlsAlloc ---
// attributes: thunk
DWORD __stdcall FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback)
{
  return __imp_FlsAlloc(lpCallback);
}


// --- Function: FlsFree ---
// attributes: thunk
BOOL __stdcall FlsFree(DWORD dwFlsIndex)
{
  return __imp_FlsFree(dwFlsIndex);
}


// --- Function: FlsGetValue ---
// attributes: thunk
PVOID __stdcall FlsGetValue(DWORD dwFlsIndex)
{
  return __imp_FlsGetValue(dwFlsIndex);
}


// --- Function: sub_14001926C ---
__int64 sub_14001926C()
{
  return qword_140045018();
}


// --- Function: FlsSetValue ---
// attributes: thunk
BOOL __stdcall FlsSetValue(DWORD dwFlsIndex, PVOID lpFlsData)
{
  return __imp_FlsSetValue(dwFlsIndex, lpFlsData);
}


// --- Function: sub_140019280 ---
int __fastcall sub_140019280(__int64 a1, LCTYPE a2, WCHAR *a3, unsigned int a4)
{
  FARPROC v4; // rax
  LCID v10; // eax

  v4 = (FARPROC)qword_140045050;
  if ( qword_140045050 != -1 )
  {
    if ( qword_140045050 )
      return ((__int64 (__fastcall *)(__int64, _QWORD, WCHAR *, _QWORD))v4)(a1, a2, a3, a4);
    v4 = sub_140018E90(0xAu, "GetLocaleInfoEx", (unsigned int *)&unk_140032CC8, (unsigned int *)"GetLocaleInfoEx");
    if ( v4 )
      return ((__int64 (__fastcall *)(__int64, _QWORD, WCHAR *, _QWORD))v4)(a1, a2, a3, a4);
  }
  v10 = sub_140019570(a1, 0i64);
  return GetLocaleInfoW(v10, a2, a3, a4);
}


// --- Function: sub_140019314 ---
__int64 __fastcall sub_140019314(__int64 a1, unsigned int a2)
{
  FARPROC v2; // rax
  LCID UserDefaultLCID; // eax

  v2 = (FARPROC)qword_140045070;
  if ( qword_140045070 != -1 )
  {
    if ( qword_140045070 )
      return ((__int64 (__fastcall *)(__int64, _QWORD))v2)(a1, a2);
    v2 = sub_140018E90(
           0xEu,
           "GetUserDefaultLocaleName",
           (unsigned int *)&unk_140032CF8,
           (unsigned int *)"GetUserDefaultLocaleName");
    if ( v2 )
      return ((__int64 (__fastcall *)(__int64, _QWORD))v2)(a1, a2);
  }
  UserDefaultLCID = GetUserDefaultLCID();
  return sub_1400193F4(UserDefaultLCID, a1, a2, 0i64);
}


// --- Function: InitializeCriticalSectionEx ---
// attributes: thunk
BOOL __stdcall InitializeCriticalSectionEx(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount, DWORD Flags)
{
  return __imp_InitializeCriticalSectionEx(lpCriticalSection, dwSpinCount, Flags);
}


// --- Function: sub_14001938C ---
int __fastcall sub_14001938C(__int64 a1)
{
  FARPROC v1; // rax
  LCID v4; // eax

  v1 = (FARPROC)qword_140045088;
  if ( qword_140045088 != -1 )
  {
    if ( qword_140045088 )
      return ((__int64 (__fastcall *)(__int64))v1)(a1);
    v1 = sub_140018E90(0x11u, "IsValidLocaleName", (unsigned int *)&unk_140032D20, (unsigned int *)"IsValidLocaleName");
    if ( v1 )
      return ((__int64 (__fastcall *)(__int64))v1)(a1);
  }
  v4 = sub_140019570(a1, 0i64);
  return IsValidLocale(v4, 1u);
}


// --- Function: sub_1400193F4 ---
__int64 __fastcall sub_1400193F4(unsigned int a1, __int64 a2, unsigned int a3, unsigned int a4)
{
  FARPROC v4; // rax

  v4 = (FARPROC)qword_140045098;
  if ( qword_140045098 != -1
    && (qword_140045098
     || (v4 = sub_140018E90(
                0x13u,
                "LCIDToLocaleName",
                (unsigned int *)&unk_140032D58,
                (unsigned int *)"LCIDToLocaleName")) != 0i64) )
  {
    return ((__int64 (__fastcall *)(_QWORD, __int64, _QWORD, _QWORD))v4)(a1, a2, a3, a4);
  }
  else
  {
    return sub_140024CFC(a1, a2, a3);
  }
}


// --- Function: sub_14001947C ---
int __fastcall sub_14001947C(
        __int64 a1,
        DWORD a2,
        const WCHAR *a3,
        unsigned int a4,
        WCHAR *lpDestStr,
        int cchDest,
        __int64 a7,
        __int64 a8,
        __int64 a9)
{
  FARPROC v9; // r10
  LCID v15; // eax

  v9 = (FARPROC)qword_140045090;
  if ( qword_140045090 != -1 )
  {
    if ( qword_140045090 )
      return ((__int64 (__fastcall *)(__int64, _QWORD, const WCHAR *, _QWORD, WCHAR *, int, __int64, __int64, __int64))v9)(
               a1,
               a2,
               a3,
               a4,
               lpDestStr,
               cchDest,
               a7,
               a8,
               a9);
    v9 = sub_140018E90(0x12u, "LCMapStringEx", (unsigned int *)&unk_140032D40, (unsigned int *)"LCMapStringEx");
    if ( v9 )
      return ((__int64 (__fastcall *)(__int64, _QWORD, const WCHAR *, _QWORD, WCHAR *, int, __int64, __int64, __int64))v9)(
               a1,
               a2,
               a3,
               a4,
               lpDestStr,
               cchDest,
               a7,
               a8,
               a9);
  }
  v15 = sub_140019570(a1, 0i64);
  return LCMapStringW(v15, a2, a3, a4, lpDestStr, cchDest);
}


// --- Function: sub_140019570 ---
__int64 __fastcall sub_140019570(__int64 a1, unsigned int a2)
{
  FARPROC v2; // rax

  v2 = (FARPROC)qword_1400450A0;
  if ( qword_1400450A0 != -1
    && (qword_1400450A0
     || (v2 = sub_140018E90(
                0x14u,
                "LocaleNameToLCID",
                (unsigned int *)&unk_140032D78,
                (unsigned int *)"LocaleNameToLCID")) != 0i64) )
  {
    return ((__int64 (__fastcall *)(__int64, _QWORD))v2)(a1, a2);
  }
  else
  {
    return sub_140024DE4(a1);
  }
}


// --- Function: sub_1400195E8 ---
FARPROC sub_1400195E8()
{
  FARPROC result; // rax

  if ( !qword_140045000[0] )
    sub_140018E90(0, "AreFileApisANSI", &dword_140032C48, &dword_140032C4C);
  sub_140018E58();
  if ( !qword_140045010 )
    sub_140018E90(
      qword_140045010 + 2,
      "EnumSystemLocalesEx",
      (unsigned int *)&unk_140032C78,
      (unsigned int *)"EnumSystemLocalesEx");
  if ( !qword_140045028 )
    sub_140018E90(
      qword_140045028 + 5,
      "GetDateFormatEx",
      (unsigned int *)&unk_140032CB0,
      (unsigned int *)"GetDateFormatEx");
  if ( !qword_140045050 )
    sub_140018E90(
      qword_140045050 + 10,
      "GetLocaleInfoEx",
      (unsigned int *)&unk_140032CC8,
      (unsigned int *)"GetLocaleInfoEx");
  if ( !qword_140045068 )
    sub_140018E90(
      qword_140045068 + 13,
      "GetTimeFormatEx",
      (unsigned int *)&unk_140032CE0,
      (unsigned int *)"GetTimeFormatEx");
  if ( !qword_140045070 )
    sub_140018E90(
      qword_140045070 + 14,
      "GetUserDefaultLocaleName",
      (unsigned int *)&unk_140032CF8,
      (unsigned int *)"GetUserDefaultLocaleName");
  if ( !qword_140045088 )
    sub_140018E90(
      qword_140045088 + 17,
      "IsValidLocaleName",
      (unsigned int *)&unk_140032D20,
      (unsigned int *)"IsValidLocaleName");
  if ( !qword_140045090 )
    sub_140018E90(
      qword_140045090 + 18,
      "LCMapStringEx",
      (unsigned int *)&unk_140032D40,
      (unsigned int *)"LCMapStringEx");
  if ( !qword_140045098 )
    sub_140018E90(
      qword_140045098 + 19,
      "LCIDToLocaleName",
      (unsigned int *)&unk_140032D58,
      (unsigned int *)"LCIDToLocaleName");
  result = (FARPROC)qword_1400450A0;
  if ( !qword_1400450A0 )
    return sub_140018E90(
             (int)qword_1400450A0 + 20,
             "LocaleNameToLCID",
             (unsigned int *)&unk_140032D78,
             (unsigned int *)"LocaleNameToLCID");
  return result;
}


// --- Function: sub_140019790 ---
bool sub_140019790()
{
  DWORD flOldProtect; // [rsp+30h] [rbp+8h] BYREF

  flOldProtect = 0;
  return VirtualProtect(qword_140045000, 0x100ui64, 2u, &flOldProtect);
}


// --- Function: sub_1400197C0 ---
bool sub_1400197C0()
{
  FARPROC v0; // rax
  bool v1; // zf

  if ( qword_140045018 == (__int64 (*)(void))-1i64 )
  {
    v0 = 0i64;
LABEL_5:
    v1 = v0 == 0i64;
    return !v1;
  }
  v1 = qword_140045018 == 0i64;
  if ( !qword_140045018 )
  {
    v0 = sub_140018E90(3u, "FlsGetValue2", (unsigned int *)&unk_140032C98, (unsigned int *)"FlsGetValue2");
    goto LABEL_5;
  }
  return !v1;
}


// --- Function: sub_140019848 ---
__int64 sub_140019848()
{
  int i; // ebx
  __int64 v1; // rax
  unsigned int v3; // [rsp+20h] [rbp-18h]

  v3 = 0;
  _vcrt_lock(8i64);
  for ( i = 3; i != dword_1400413A8; ++i )
  {
    v1 = *((_QWORD *)qword_1400413B0 + i);
    if ( v1 )
    {
      if ( (*(_DWORD *)(v1 + 20) & 0x2000) != 0 && (unsigned int)sub_14001324C(*((FILE **)qword_1400413B0 + i)) != -1 )
        ++v3;
      DeleteCriticalSection((LPCRITICAL_SECTION)(*((_QWORD *)qword_1400413B0 + i) + 48i64));
      sub_140018D90(*((LPVOID *)qword_1400413B0 + i));
      *((_QWORD *)qword_1400413B0 + i) = 0i64;
    }
  }
  _vcrt_unlock(8i64);
  return v3;
}


// --- Function: sub_1400198FC ---
__int64 __fastcall sub_1400198FC(__int64 a1)
{
  __int64 result; // rax

  result = *(_DWORD *)(a1 + 20) >> 13;
  if ( (*(_DWORD *)(a1 + 20) & 0x2000) != 0 )
  {
    result = *(_DWORD *)(a1 + 20) >> 6;
    if ( (*(_DWORD *)(a1 + 20) & 0x40) != 0 )
    {
      sub_140018D90(*(LPVOID *)(a1 + 8));
      _InterlockedAnd((volatile signed __int32 *)(a1 + 20), 0xFFFFFEBF);
      result = 0i64;
      *(_QWORD *)(a1 + 8) = 0i64;
      *(_QWORD *)a1 = 0i64;
      *(_DWORD *)(a1 + 16) = 0;
    }
  }
  return result;
}


// --- Function: sub_140019940 ---
void sub_140019940()
{
  LPBYTE v0; // rsi
  __int64 v1; // rdi
  HANDLE *v2; // rbx
  __int64 v3; // rbp
  __int64 v4; // rcx
  __int64 v5; // rdx
  struct _STARTUPINFOW StartupInfo; // [rsp+20h] [rbp-78h] BYREF

  sub_140029E10(&StartupInfo, 0i64, 104i64);
  GetStartupInfoW(&StartupInfo);
  if ( StartupInfo.cbReserved2 && StartupInfo.lpReserved2 )
  {
    v0 = StartupInfo.lpReserved2 + 4;
    v1 = 0x2000i64;
    v2 = (HANDLE *)&StartupInfo.lpReserved2[*(_DWORD *)StartupInfo.lpReserved2 + 4];
    if ( *(int *)StartupInfo.lpReserved2 < 0x2000 )
      v1 = *(unsigned int *)StartupInfo.lpReserved2;
    sub_14002217C((unsigned int)v1);
    if ( (int)v1 > dword_140041CD0 )
      v1 = (unsigned int)dword_140041CD0;
    if ( (_DWORD)v1 )
    {
      v3 = 0i64;
      do
      {
        if ( *v2 != (HANDLE)-1i64 && *v2 != (HANDLE)-2i64 && (*v0 & 1) != 0 && ((*v0 & 8) != 0 || GetFileType(*v2)) )
        {
          v4 = qword_1400418D0[v3 >> 6];
          v5 = 9 * (v3 & 0x3F);
          *(_QWORD *)(v4 + 8 * v5 + 40) = *v2;
          *(_BYTE *)(v4 + 8 * v5 + 56) = *v0;
        }
        ++v3;
        ++v0;
        ++v2;
        --v1;
      }
      while ( v1 );
    }
  }
}


// --- Function: sub_140019A40 ---
__int64 sub_140019A40()
{
  int v0; // esi
  __int64 v1; // r14
  __int64 v2; // rcx
  __int64 v3; // rbx
  __int64 v4; // rdi
  __int64 v5; // rax
  __int64 result; // rax
  bool v7; // cf
  DWORD v8; // ecx
  HANDLE StdHandle; // rax
  HANDLE v10; // rbp

  v0 = 0;
  v1 = 0i64;
  do
  {
    v2 = v0 & 0x3F;
    v3 = 9 * v2;
    v4 = qword_1400418D0[(__int64)v0 >> 6];
    v5 = *(_QWORD *)(v4 + 72 * v2 + 40);
    v7 = v5 == -2;
    result = v5 + 2;
    if ( v7 || result == 1 )
    {
      *(_BYTE *)(v4 + 72 * v2 + 56) = -127;
      if ( v0 )
      {
        if ( v0 == 1 )
          v8 = -11;
        else
          v8 = -12;
      }
      else
      {
        v8 = -10;
      }
      StdHandle = GetStdHandle(v8);
      v10 = StdHandle;
      if ( (unsigned __int64)StdHandle + 1 > 1 && (LODWORD(result) = GetFileType(StdHandle), (_DWORD)result) )
      {
        result = (unsigned __int8)result;
        *(_QWORD *)(v4 + 8 * v3 + 40) = v10;
        if ( (unsigned __int8)result == 2 )
        {
          *(_BYTE *)(v4 + 8 * v3 + 56) |= 0x40u;
        }
        else if ( (_DWORD)result == 3 )
        {
          *(_BYTE *)(v4 + 8 * v3 + 56) |= 8u;
        }
      }
      else
      {
        *(_BYTE *)(v4 + 8 * v3 + 56) |= 0x40u;
        *(_QWORD *)(v4 + 8 * v3 + 40) = -2i64;
        result = (__int64)qword_1400413B0;
        if ( qword_1400413B0 )
        {
          result = *(_QWORD *)((char *)qword_1400413B0 + v1);
          *(_DWORD *)(result + 24) = -2;
        }
      }
    }
    else
    {
      *(_BYTE *)(v4 + 72 * v2 + 56) |= 0x80u;
    }
    ++v0;
    v1 += 8i64;
  }
  while ( v0 != 3 );
  return result;
}


// --- Function: sub_140019ED4 ---
struct __acrt_ptd *sub_140019ED4()
{
  DWORD LastError; // edi
  struct __acrt_ptd *v1; // rsi
  struct __acrt_ptd *v3; // rax
  struct __acrt_ptd *v4; // rbx

  LastError = GetLastError();
  v1 = 0i64;
  if ( !FlsSetValue(dwFlsIndex, (PVOID)0xFFFFFFFFFFFFFFFFi64) )
    goto LABEL_2;
  v3 = (struct __acrt_ptd *)calloc_base(1ui64, 0x3C8ui64);
  v4 = v3;
  if ( !v3 )
  {
    FlsSetValue(dwFlsIndex, 0i64);
    sub_140018D90(0i64);
LABEL_2:
    SetLastError(LastError);
    return 0i64;
  }
  if ( FlsSetValue(dwFlsIndex, v3) )
  {
    construct_ptd_array(v4);
    sub_140018D90(0i64);
    v1 = v4;
  }
  else
  {
    FlsSetValue(dwFlsIndex, 0i64);
    sub_140018D90(v4);
  }
  SetLastError(LastError);
  return v1;
}


// --- Function: sub_140019FF4 ---
__int64 sub_140019FF4()
{
  __int64 result; // rax

  result = sub_14001A054();
  if ( !result )
    abort();
  return result;
}


// --- Function: sub_14001A010 ---
void *sub_14001A010()
{
  void *result; // rax

  if ( dwFlsIndex == -1 )
    result = 0i64;
  else
    result = FlsGetValue(dwFlsIndex);
  if ( result == (void *)-1i64 || !result && (result = sub_140019ED4()) == 0i64 )
    abort();
  return result;
}


// --- Function: sub_14001A054 ---
struct __acrt_ptd *sub_14001A054()
{
  void *v0; // rdi
  __int64 v1; // rax
  DWORD LastError; // ebx
  void *Value; // rax

  v0 = 0i64;
  if ( byte_140041CD4 )
  {
    if ( dwFlsIndex == -1 )
      v1 = 0i64;
    else
      v1 = sub_14001926C();
    if ( v1 != -1 )
    {
      if ( !v1 )
        return sub_140019ED4();
      return (struct __acrt_ptd *)v1;
    }
  }
  else
  {
    LastError = GetLastError();
    if ( dwFlsIndex == -1 )
      Value = 0i64;
    else
      Value = FlsGetValue(dwFlsIndex);
    if ( Value != (void *)-1i64 )
    {
      if ( !Value )
        Value = sub_140019ED4();
      v0 = Value;
    }
    SetLastError(LastError);
  }
  return (struct __acrt_ptd *)v0;
}


// --- Function: sub_14001A0E4 ---
char *__fastcall sub_14001A0E4(__int64 a1, __int64 a2)
{
  __int64 v3; // rbx
  char *Value; // rax

  v3 = 0i64;
  if ( dwFlsIndex == -1 )
    Value = 0i64;
  else
    Value = (char *)FlsGetValue(dwFlsIndex);
  if ( Value != (char *)-1i64 )
  {
    if ( Value )
      return &Value[968 * a2];
    Value = (char *)sub_140019ED4();
    if ( Value )
      return &Value[968 * a2];
  }
  return (char *)v3;
}


// --- Function: sub_14001A140 ---
char sub_14001A140()
{
  byte_140041CD4 = sub_1400197C0();
  dwFlsIndex = FlsAlloc(destroy_fls);
  if ( dwFlsIndex == -1 )
    return 0;
  if ( !sub_14001A054() )
  {
    _vcrt_uninitialize_ptd(0i64);
    return 0;
  }
  return 1;
}


// --- Function: sub_14001A210 ---
__int64 __fastcall sub_14001A210(__int64 a1, __int64 *a2)
{
  __int64 result; // rax

  result = qword_140041CD8;
  if ( *a2 != qword_140041CD8 )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_14003F470) == 0 )
    {
      result = _acrt_update_thread_locale_data();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14001A244 ---
__int64 __fastcall sub_14001A244(__int64 a1, __int64 *a2, __int64 a3)
{
  __int64 result; // rax

  result = qword_140041CD8[a3];
  if ( *a2 != result )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_14003F470) == 0 )
    {
      result = _acrt_update_thread_locale_data();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14001A27C ---
__int64 __fastcall sub_14001A27C(__int64 a1, __int64 *a2)
{
  __int64 result; // rax

  result = (__int64)qword_140041E20;
  if ( (struct __crt_multibyte_data *)*a2 != qword_140041E20 )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_14003F470) == 0 )
    {
      result = sub_14002140C();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14001A2B0 ---
__int64 __fastcall sub_14001A2B0(__int64 a1, __int64 *a2, __int64 a3)
{
  __int64 result; // rax

  result = (__int64)*(&qword_140041E20 + a3);
  if ( *a2 != result )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_14003F470) == 0 )
    {
      result = sub_14002140C();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14001A2E8 ---
__int64 __fastcall sub_14001A2E8(
        __int64 *a1,
        __int64 a2,
        unsigned __int64 a3,
        int a4,
        __int64 a5,
        int a6,
        char a7,
        int a8,
        unsigned int a9,
        __int64 a10)
{
  int v10; // edi
  _BYTE *v11; // rbx
  __int64 result; // rax
  _BYTE *v14; // rax
  char *v15; // r12
  __int64 v16; // r15
  _BYTE *v17; // rsi
  char v18; // al
  unsigned __int64 v19; // r10
  unsigned __int16 v20; // ax
  char *i; // rcx
  char v22; // dl
  _BYTE *v23; // r9
  __int64 v24; // rcx
  __int64 v25; // rdx
  char v26; // al
  _BYTE *v27; // r8

  *(_BYTE *)a2 = 0;
  v10 = 0;
  if ( a6 >= 0 )
    v10 = a6;
  v11 = (_BYTE *)a2;
  if ( a3 <= v10 + 11 )
  {
    *(_BYTE *)(a10 + 48) = 1;
    *(_DWORD *)(a10 + 44) = 34;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a10);
    return 34i64;
  }
  if ( (((unsigned __int64)*a1 >> 52) & 0x7FF) != 2047 )
  {
    if ( *a1 < 0 )
    {
      *(_BYTE *)a2 = 45;
      v11 = (_BYTE *)(a2 + 1);
    }
    v15 = v11 + 1;
    v16 = 1023i64;
    if ( (*a1 & 0x7FF0000000000000i64) != 0 )
    {
      *v11 = 49;
    }
    else
    {
      *v11 = 48;
      v16 = (*a1 & 0xFFFFFFFFFFFFFi64) != 0 ? 0x3FE : 0;
    }
    v17 = v11 + 2;
    if ( v10 )
    {
      if ( !*(_BYTE *)(a10 + 40) )
        sub_140011CF0(a10);
      v18 = ***(_BYTE ***)(*(_QWORD *)(a10 + 24) + 248i64);
    }
    else
    {
      v18 = 0;
    }
    *v15 = v18;
    if ( (*a1 & 0xFFFFFFFFFFFFFi64) != 0 )
    {
      a2 = 48i64;
      v19 = 0xF000000000000i64;
      while ( v10 > 0 )
      {
        v20 = ((v19 & *a1 & 0xFFFFFFFFFFFFFi64) >> a2) + 48;
        if ( v20 > 0x39u )
          LOBYTE(v20) = 32 * (a7 ^ 1) + 7 + v20;
        *v17 = v20;
        --v10;
        ++v17;
        v19 >>= 4;
        LOWORD(a2) = a2 - 4;
        if ( (a2 & 0x8000u) != 0i64 )
          goto LABEL_36;
      }
      if ( !(unsigned __int8)sub_14001ACE0(a1, v19, (unsigned __int16)a2, a9) )
        goto LABEL_38;
      for ( i = v17 - 1; ; --i )
      {
        v22 = *i;
        if ( ((*i - 70) & 0xDF) != 0 )
          break;
        *i = 48;
      }
      if ( i == v15 )
      {
        ++*(i - 1);
      }
      else
      {
        if ( v22 == 57 )
          v22 = 32 * (a7 ^ 1) + 64;
        *i = v22 + 1;
      }
    }
LABEL_36:
    if ( v10 > 0 )
    {
      LOBYTE(a2) = 48;
      sub_140029E10(v17, a2, (unsigned int)v10);
      v17 += (unsigned int)v10;
    }
LABEL_38:
    if ( !*v15 )
      v17 = v11 + 1;
    *v17 = 32 * (a7 ^ 1) + 80;
    v23 = v17 + 2;
    v24 = (((unsigned __int64)*a1 >> 52) & 0x7FF) - v16;
    v25 = v24;
    if ( v24 < 0 )
      v24 = v16 - (((unsigned __int64)*a1 >> 52) & 0x7FF);
    v26 = 43;
    v27 = v17 + 2;
    if ( v25 < 0 )
      v26 = 45;
    v17[1] = v26;
    *v23 = 48;
    if ( (v24 >= 1000 && (v27 = v17 + 3, *v23 = v24 / 1000 + 48, v24 %= 1000i64, v17 + 3 != v17 + 2) || v24 >= 100)
      && (*v27 = v24 / 100 + 48, ++v27, v24 %= 100i64, v27 != v23)
      || v24 >= 10 )
    {
      *v27++ = v24 / 10 + 48;
      v24 %= 10i64;
    }
    *v27 = v24 + 48;
    v27[1] = 0;
    return 0i64;
  }
  result = sub_14001A67C((_DWORD)a1, a2, a3, a4, a5, v10, 0, a8, a9, a10);
  if ( (_DWORD)result )
  {
    *v11 = 0;
    return result;
  }
  v14 = (_BYTE *)sub_1400294AC(v11, 101i64);
  if ( v14 )
  {
    *v14 = 32 * (a7 ^ 1) + 80;
    v14[3] = 0;
  }
  return 0i64;
}


// --- Function: sub_14001A67C ---
__int64 __fastcall sub_14001A67C(
        __int64 *a1,
        _BYTE *a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        int a6,
        char a7,
        int a8,
        int a9,
        __int64 a10)
{
  __int64 v12; // rcx
  int v13; // eax
  BOOL v14; // er9
  BOOL v15; // ecx
  int v16; // edx
  __int64 result; // rax
  int v18; // er9
  __int128 v19; // [rsp+40h] [rbp-18h] BYREF

  v12 = *a1;
  v19 = 0i64;
  v13 = sub_14002506C(v12, a6 + 1, 1, (unsigned int)&v19, a4, a5);
  v14 = v19 == 45;
  v15 = a6 > 0;
  v16 = a3 - v15 - v14;
  if ( a3 == -1 )
    v16 = -1;
  result = sub_140024F5C((int)a2 + v14 + v15, v16, a6 + 1, (unsigned int)&v19, v13, a9, a10);
  if ( (_DWORD)result )
  {
    *a2 = 0;
  }
  else
  {
    LOBYTE(v18) = a7;
    return sub_14001A780((_DWORD)a2, a3, a6, v18, a8, (__int64)&v19, 0, a10);
  }
  return result;
}


// --- Function: sub_14001A780 ---
__int64 __fastcall sub_14001A780(
        _BYTE *a1,
        unsigned __int64 a2,
        int a3,
        char a4,
        int a5,
        __int64 a6,
        unsigned __int8 a7,
        __int64 a8)
{
  int v8; // eax
  __int64 v9; // rbp
  _BYTE *v14; // rdx
  __int64 v15; // r8
  _BYTE *v16; // rbx
  _BYTE *v17; // rbx
  __int64 v18; // rdx
  _BYTE *v19; // rcx
  int v20; // er8

  v8 = 0;
  v9 = a3;
  if ( a3 > 0 )
    v8 = a3;
  if ( a2 > v8 + 9 )
  {
    if ( a7 )
    {
      v14 = &a1[*(_DWORD *)a6 == 45];
      if ( a3 > 0 )
      {
        v15 = -1i64;
        do
          ++v15;
        while ( v14[v15] );
        sub_140029770(v14 + 1, v14, v15 + 1);
      }
    }
    v16 = a1;
    if ( *(_DWORD *)a6 == 45 )
    {
      *a1 = 45;
      v16 = a1 + 1;
    }
    if ( (int)v9 > 0 )
    {
      *v16 = v16[1];
      ++v16;
      if ( !*(_BYTE *)(a8 + 40) )
        sub_140011CF0(a8);
      *v16 = ***(_BYTE ***)(*(_QWORD *)(a8 + 24) + 248i64);
    }
    v17 = &v16[v9 + (a7 ^ 1i64)];
    v18 = a2 + a1 - v17;
    if ( a2 == -1i64 )
      v18 = -1i64;
    if ( (unsigned int)sub_140018BA0(v17, v18, (__int64)"e+000") )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    v19 = v17 + 2;
    if ( a4 )
      *v17 = 69;
    if ( **(_BYTE **)(a6 + 8) != 48 )
    {
      v20 = *(_DWORD *)(a6 + 4) - 1;
      if ( v20 < 0 )
      {
        v20 = 1 - *(_DWORD *)(a6 + 4);
        v17[1] = 45;
      }
      if ( v20 >= 100 )
      {
        v17[2] += v20 / 100;
        v20 %= 100;
      }
      if ( v20 >= 10 )
      {
        v17[3] += v20 / 10;
        LOBYTE(v20) = v20 % 10;
      }
      v17[4] += v20;
    }
    if ( a5 == 2 && *v19 == 48 )
      sub_140029770(v19, v17 + 3, 3i64);
    return 0i64;
  }
  else
  {
    *(_BYTE *)(a8 + 48) = 1;
    *(_DWORD *)(a8 + 44) = 34;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a8);
    return 34i64;
  }
}


// --- Function: sub_14001A964 ---
__int64 __fastcall sub_14001A964(
        __int64 *a1,
        _BYTE *a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        int a6,
        int a7,
        __int64 a8)
{
  __int64 v10; // rcx
  int v11; // eax
  BOOL v12; // er9
  int v13; // edx
  __int64 result; // rax
  __int128 v15; // [rsp+40h] [rbp-18h] BYREF

  v10 = *a1;
  v15 = 0i64;
  v11 = sub_14002506C(v10, a6, 0, (unsigned int)&v15, a4, a5);
  v12 = v15 == 45;
  v13 = a3 - v12;
  if ( a3 == -1 )
    v13 = -1;
  result = sub_140024F5C(v12 + (int)a2, v13, a6 + DWORD1(v15), (unsigned int)&v15, v11, a7, a8);
  if ( !(_DWORD)result )
    return sub_14001AA3C((_DWORD)a2, a3, a6, (unsigned int)&v15, 0, a8);
  *a2 = 0;
  return result;
}


// --- Function: sub_14001AA3C ---
__int64 __fastcall sub_14001AA3C(_BYTE *a1, __int64 a2, int a3, __int64 a4, char a5, __int64 a6)
{
  __int64 v7; // rcx
  int v9; // esi
  __int64 v10; // rax
  __int64 v11; // rdi
  bool v12; // al
  __int64 v13; // r8
  _BYTE *v14; // rbx
  _BYTE *v15; // r14
  __int64 v16; // r8
  int v17; // eax
  int v18; // eax

  v7 = *(int *)(a4 + 4);
  v9 = a3;
  if ( a5 && (_DWORD)v7 - 1 == a3 )
    *(_WORD *)&a1[(*(_DWORD *)a4 == 45) - 1 + v7] = 48;
  if ( *(_DWORD *)a4 == 45 )
    *a1++ = 45;
  v10 = *(int *)(a4 + 4);
  v11 = -1i64;
  if ( (int)v10 > 0 )
  {
    v14 = &a1[v10];
  }
  else
  {
    v12 = !(_DWORD)v10 && **(_BYTE **)(a4 + 8) == 48;
    if ( !a5 || !v12 )
    {
      v13 = -1i64;
      do
        ++v13;
      while ( a1[v13] );
      sub_140029770(a1 + 1, a1, v13 + 1);
    }
    *a1 = 48;
    v14 = a1 + 1;
  }
  if ( v9 > 0 )
  {
    v15 = v14 + 1;
    v16 = -1i64;
    do
      ++v16;
    while ( v14[v16] );
    sub_140029770(v14 + 1, v14, v16 + 1);
    if ( !*(_BYTE *)(a6 + 40) )
      sub_140011CF0(a6);
    *v14 = ***(_BYTE ***)(*(_QWORD *)(a6 + 24) + 248i64);
    v17 = *(_DWORD *)(a4 + 4);
    if ( v17 < 0 )
    {
      v18 = -v17;
      if ( a5 || v18 < v9 )
        v9 = v18;
      do
        ++v11;
      while ( v15[v11] );
      sub_140029770(&v15[v9], v15, v11 + 1);
      sub_140029E10(v15, 48i64, v9);
    }
  }
  return 0i64;
}


// --- Function: sub_14001AB8C ---
__int64 __fastcall sub_14001AB8C(
        __int64 *a1,
        _BYTE *a2,
        unsigned __int64 a3,
        __int64 a4,
        __int64 a5,
        int a6,
        char a7,
        int a8,
        int a9,
        __int64 a10)
{
  __int64 v11; // rcx
  int v13; // eax
  _BOOL8 v14; // r8
  int v15; // edx
  int v16; // er15
  _BYTE *v17; // rbx
  __int64 result; // rax
  int v19; // eax
  __int128 v21; // [rsp+40h] [rbp-18h] BYREF

  v11 = *a1;
  v21 = 0i64;
  v13 = sub_14002506C(v11, a6, 0, (unsigned int)&v21, a4, a5);
  v14 = (_DWORD)v21 == 45;
  v15 = a3 - v14;
  v16 = DWORD1(v21) - 1;
  v17 = &a2[v14];
  if ( a3 == -1i64 )
    v15 = -1;
  result = sub_140024F5C((_DWORD)v17, v15, a6, (unsigned int)&v21, v13, a9, a10);
  if ( (_DWORD)result )
  {
    *a2 = 0;
  }
  else
  {
    v19 = DWORD1(v21) - 1;
    if ( DWORD1(v21) - 1 < -4 || v19 >= a6 )
    {
      return sub_14001A780(a2, a3, a6, a7, a8, (__int64)&v21, 1u, a10);
    }
    else
    {
      if ( v16 < v19 )
      {
        while ( *v17++ )
          ;
        *(v17 - 2) = 0;
      }
      return sub_14001AA3C(a2, a3, a6, (__int64)&v21, 1, a10);
    }
  }
  return result;
}


// --- Function: sub_14001ACE0 ---
char __fastcall sub_14001ACE0(unsigned __int64 *a1, __int64 a2, __int16 a3, int a4)
{
  int v4; // er14
  unsigned __int64 v6; // rbx
  int v9; // eax
  unsigned __int64 v10; // r8
  unsigned __int64 v11; // rax
  char v12; // dl

  v4 = a3;
  v6 = (a2 & *a1 & 0xFFFFFFFFFFFFFi64) >> a3;
  if ( !a4 )
    return (unsigned __int16)v6 >= 8u;
  v9 = fegetround();
  switch ( v9 )
  {
    case 0:
      v10 = *a1;
      v11 = (a2 & *a1 & 0xFFFFFFFFFFFFFi64) >> v4;
      if ( (unsigned __int16)v11 > 8u )
        return 1;
      if ( (unsigned __int16)v11 >= 8u )
      {
        v12 = 1;
        if ( (v10 & ((1i64 << v4) - 1) & 0xFFFFFFFFFFFFFi64) == 0 )
        {
          if ( v4 == 48 )
            LOBYTE(v10) = (v10 & 0x7FF0000000000000i64) != 0;
          else
            v10 = (a2 & (v10 >> 4) & 0xFFFFFFFFFFFFi64) >> v4;
          return v10 & 1;
        }
        return v12;
      }
      return 0;
    case 512:
      return (_WORD)v6 && (*a1 & 0x8000000000000000ui64) == 0i64;
    case 256:
      return (_WORD)v6 && (*a1 & 0x8000000000000000ui64) != 0i64;
  }
  return 0;
}


// --- Function: sub_14001ADF8 ---
__int64 __fastcall sub_14001ADF8(
        __int64 *a1,
        _BYTE *a2,
        unsigned __int64 a3,
        __int64 a4,
        __int64 a5,
        int a6,
        int a7,
        unsigned __int64 a8,
        int a9,
        __int64 a10)
{
  unsigned __int64 v10; // r11
  _BYTE *v11; // r10
  bool v13; // si
  __int64 v14; // rdx
  unsigned int v15; // er8
  unsigned __int64 v16; // rcx
  unsigned __int64 v17; // rdx
  unsigned __int64 v18; // r8
  int v19; // edx
  unsigned int v20; // ebx

  v10 = a3;
  v11 = a2;
  if ( !a2 || !a3 || !a4 || !a5 )
  {
    *(_BYTE *)(a10 + 48) = 1;
    *(_DWORD *)(a10 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a10);
    return 22i64;
  }
  v13 = a6 == 65 || (unsigned int)(a6 - 69) <= 2;
  if ( (a8 & 8) != 0 || (v14 = *a1, (((unsigned __int64)*a1 >> 52) & 0x7FF) != 2047) )
  {
    v19 = (a8 >> 4) & 1 | 2;
    v20 = (a8 & 0x20) != 0 ? a9 : 0;
    if ( a6 != 65 )
    {
      switch ( a6 )
      {
        case 'E':
          return sub_14001A67C(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
        case 'F':
          return sub_14001A964(a1, v11, a3, a4, a5, a7, v20, a10);
        case 'G':
          return sub_14001AB8C(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
      }
      if ( a6 != 97 )
      {
        if ( a6 != 101 )
        {
          if ( a6 != 102 )
            return sub_14001AB8C(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
          return sub_14001A964(a1, v11, a3, a4, a5, a7, v20, a10);
        }
        return sub_14001A67C(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
      }
    }
    return sub_14001A2E8(a1, (__int64)v11, a3, a4, a5, a7, v13, v19, v20, a10);
  }
  v15 = 12;
  if ( (v14 & 0xFFFFFFFFFFFFFi64) != 0 )
  {
    if ( v14 < 0 && (v14 & 0xFFFFFFFFFFFFFi64) == 0x8000000000000i64 )
      v16 = 12i64;
    else
      v16 = (-(__int64)((v14 & 0x8000000000000i64) != 0) & 0xFFFFFFFFFFFFFFFCui64) + 8;
  }
  else
  {
    v16 = 0i64;
  }
  v17 = (unsigned __int64)v14 >> 63;
  if ( v10 >= v17 + 4 )
  {
    v18 = -1i64;
    if ( (_BYTE)v17 )
    {
      *v11++ = 45;
      *v11 = 0;
      if ( v10 != -1i64 )
        --v10;
    }
    do
      ++v18;
    while ( *((_BYTE *)*(&off_140033440 + 2 * !v13 + v16) + v18) );
    if ( (unsigned int)sub_140018BA0(v11, v10, (__int64)*(&off_140033440 + 2 * !v13 + v16 + (v10 <= v18))) )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    return 0;
  }
  else
  {
    *v11 = 0;
  }
  return v15;
}


// --- Function: sub_14001B0E0 ---
__int64 __fastcall sub_14001B0E0(int *a1, _BYTE *a2, unsigned __int64 a3, unsigned __int16 a4, __int64 a5)
{
  unsigned int v5; // ebx
  __int64 v9; // rdi
  unsigned int v10; // esi
  __int64 v11; // rax
  int v12; // ecx
  int v13; // eax
  __int64 result; // rax
  int v15; // eax
  __int64 v16; // [rsp+68h] [rbp+10h] BYREF
  unsigned __int16 v17; // [rsp+78h] [rbp+20h] BYREF

  v17 = a4;
  v5 = 0;
  if ( !a2 && a3 )
  {
    if ( a1 )
      *a1 = 0;
    return 0i64;
  }
  if ( a1 )
    *a1 = -1;
  v9 = a5;
  if ( a3 > 0x7FFFFFFF )
  {
    v10 = 22;
LABEL_39:
    *(_DWORD *)(v9 + 44) = v10;
    *(_BYTE *)(v9 + 48) = 1;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, v9);
    return v10;
  }
  if ( !*(_BYTE *)(a5 + 40) )
  {
    sub_140011CF0(a5);
    a4 = v17;
  }
  v11 = *(_QWORD *)(v9 + 24);
  v12 = *(_DWORD *)(v11 + 12);
  if ( v12 != 65001 )
  {
    if ( !*(_QWORD *)(v11 + 312) )
    {
      if ( a4 > 0xFFu )
      {
        if ( a2 && a3 )
          sub_140029E10(a2, 0i64, a3);
        goto LABEL_23;
      }
      if ( !a2 )
      {
LABEL_27:
        if ( a1 )
          *a1 = 1;
        return 0i64;
      }
      if ( a3 )
      {
        *a2 = a4;
        goto LABEL_27;
      }
LABEL_38:
      v10 = 34;
      goto LABEL_39;
    }
    LODWORD(v16) = 0;
    v15 = sub_14001FD78(v12, 0, (unsigned int)&v17, 1, (_DWORD)a2, a3, 0i64, (__int64)&v16);
    if ( v15 )
    {
      if ( !(_DWORD)v16 )
      {
        if ( a1 )
          *a1 = v15;
        return 0i64;
      }
    }
    else if ( GetLastError() == 122 )
    {
      if ( a2 && a3 )
        sub_140029E10(a2, 0i64, a3);
      goto LABEL_38;
    }
LABEL_23:
    result = 42i64;
    *(_DWORD *)(v9 + 44) = 42;
    *(_BYTE *)(v9 + 48) = 1;
    return result;
  }
  v16 = 0i64;
  v13 = sub_1400262EC(a2, a4, &v16, v9);
  if ( a1 )
    *a1 = v13;
  if ( v13 <= 4 )
    return 0i64;
  if ( *(_BYTE *)(v9 + 48) )
    return *(unsigned int *)(v9 + 44);
  return v5;
}


// --- Function: sub_14001B290 ---
__int64 __fastcall sub_14001B290(_WORD *a1, unsigned __int8 *a2, unsigned __int64 a3, __int64 a4)
{
  __int64 v8; // rdx
  unsigned int v9; // er10
  __int64 result; // rax
  int v11; // er9

  if ( !a2 || !a3 )
  {
    qword_140041CE0 = 0i64;
    return 0i64;
  }
  if ( !*a2 )
  {
    if ( a1 )
      *a1 = 0;
    return 0i64;
  }
  if ( !*(_BYTE *)(a4 + 40) )
    sub_140011CF0(a4);
  v8 = *(_QWORD *)(a4 + 24);
  v9 = *(_DWORD *)(v8 + 12);
  if ( v9 != 65001 )
  {
    if ( !*(_QWORD *)(v8 + 312) )
    {
      if ( a1 )
        *a1 = *a2;
      return 1i64;
    }
    if ( *(__int16 *)(*(_QWORD *)v8 + 2i64 * *a2) >= 0 )
    {
      if ( (unsigned int)sub_14001FCE8(v9, 9i64, a2) )
        return 1i64;
    }
    else
    {
      v11 = *(_DWORD *)(v8 + 8);
      if ( v11 > 1 && (int)a3 >= v11 && (unsigned int)sub_14001FCE8(v9, 9i64, a2)
        || a3 >= *(int *)(*(_QWORD *)(a4 + 24) + 8i64) && a2[1] )
      {
        return *(unsigned int *)(*(_QWORD *)(a4 + 24) + 8i64);
      }
    }
    *(_BYTE *)(a4 + 48) = 1;
    result = 0xFFFFFFFFi64;
    *(_DWORD *)(a4 + 44) = 42;
    return result;
  }
  result = sub_14001B6A4((_DWORD)a1, (_DWORD)a2, a3, (unsigned int)&qword_140041CE0, a4);
  if ( (int)result < 0 )
    return 0xFFFFFFFFi64;
  return result;
}


// --- Function: sub_14001B408 ---
char __fastcall sub_14001B408(char *a1)
{
  char v1; // dl
  char result; // al

  v1 = *a1;
  if ( *a1 >= 0 )
    return *a1 != 0;
  if ( (v1 & 0xE0) == 0xC0 )
    return 2;
  if ( (v1 & 0xF0) == 0xE0 )
    return 3;
  result = -1;
  if ( (v1 & 0xF8) == 0xF0 )
    return 4;
  return result;
}


// --- Function: sub_14001B440 ---
__int64 __fastcall sub_14001B440(__int64 a1, char *a2, unsigned __int64 a3, _BYTE *a4, __int64 a5)
{
  _BYTE *v5; // rbx
  char *v6; // rdi
  unsigned __int64 v8; // rbp
  _DWORD *v9; // r14
  int v11; // eax
  int v12; // eax
  unsigned int v13; // edx
  unsigned __int64 v14; // r10
  char v15; // cl
  int v16[2]; // [rsp+18h] [rbp-60h]
  __int64 v17; // [rsp+20h] [rbp-58h]
  int v18; // [rsp+28h] [rbp-50h]

  v5 = &unk_140041CE8;
  v6 = (char *)byte_140039420;
  if ( a4 )
    v5 = a4;
  v8 = 1i64;
  if ( a2 )
    v8 = a3;
  if ( a2 )
    v6 = a2;
  v9 = (_DWORD *)(a1 & -(__int64)(a2 != 0i64));
  if ( !v8 )
    return -2i64;
  if ( *((_WORD *)v5 + 3) )
  {
    LOBYTE(a3) = v5[4];
    v13 = *(_DWORD *)v5;
    LOBYTE(a4) = v5[6];
    if ( (unsigned __int8)(a3 - 2) > 2u || !(_BYTE)a4 || (unsigned __int8)a4 >= (unsigned __int8)a3 )
      return sub_140026398(v5, a5, a3, a4, v17, v18);
    goto LABEL_19;
  }
  LOBYTE(v11) = sub_14001B408(v6);
  a3 = v11;
  v12 = (unsigned __int8)*v6++;
  if ( (unsigned int)a3 > 1 )
  {
    if ( (unsigned int)(a3 - 2) > 2 )
      return sub_140026398(v5, a5, a3, a4, v17, v18);
    LOBYTE(a4) = a3;
    v13 = v12 & ((1 << (7 - a3)) - 1);
LABEL_19:
    v14 = (unsigned __int8)a4;
    if ( (unsigned __int8)a4 >= v8 )
      v14 = v8;
    while ( v6 - a2 < v14 )
    {
      v15 = *v6++;
      if ( (v15 & 0xC0) != 0x80 )
        return sub_140026398(v5, a5, a3, a4, v17, v18);
      v13 = (v13 << 6) | v15 & 0x3F;
    }
    if ( v14 < (unsigned __int8)a4 )
    {
      *((_WORD *)v5 + 2) = (unsigned __int8)a3;
      *((_WORD *)v5 + 3) = (unsigned __int8)((_BYTE)a4 - v14);
      *(_DWORD *)v5 = v13;
      return -2i64;
    }
    if ( v13 - 55296 > 0x7FF && v13 < 0x110000 )
    {
      v17 = 0x80000000080i64;
      v18 = 0x10000;
      if ( v13 >= v16[(unsigned __int8)a3] )
      {
        if ( v9 )
          *v9 = v13;
        return sub_140026390((unsigned __int8)a4 & (unsigned __int64)-(__int64)(v13 != 0), v5);
      }
    }
    return sub_140026398(v5, a5, a3, a4, v17, v18);
  }
  if ( v9 )
    *v9 = v12;
  return a3;
}


// --- Function: sub_14001B6A4 ---
unsigned __int64 __fastcall sub_14001B6A4(__int16 *a1, char *a2, unsigned __int64 a3, _BYTE *a4, __int64 a5)
{
  unsigned __int64 result; // rax
  __int16 v7; // cx
  unsigned int v8[6]; // [rsp+30h] [rbp-18h] BYREF

  v8[0] = 0;
  result = sub_14001B440((__int64)v8, a2, a3, a4, a5);
  if ( result <= 4 )
  {
    v7 = v8[0];
    if ( v8[0] > 0xFFFF )
      v7 = -3;
    if ( a1 )
      *a1 = v7;
  }
  return result;
}


// --- Function: sub_14001B6EC ---
__int64 __fastcall sub_14001B6EC(_WORD *a1, char **a2, unsigned __int64 a3, _BYTE *a4, __int64 a5)
{
  char *v5; // rdi
  unsigned __int64 v7; // rsi
  _WORD *v10; // rbx
  __int64 v11; // r15
  unsigned __int64 v12; // r8
  __int64 v13; // rax
  __int16 v14; // cx
  unsigned int v15; // ecx
  __int64 i; // rbx
  __int64 v18; // rsi
  unsigned __int64 v19; // r8
  __int64 v20; // rax
  __int64 v21; // rcx
  unsigned int v22; // [rsp+60h] [rbp+8h] BYREF

  v5 = *a2;
  v7 = a3;
  if ( !a1 )
  {
    v18 = a5;
    for ( i = 0i64; ; i = v21 + 1 )
    {
      if ( *v5 )
        v19 = v5[1] ? (v5[2] != 0) + 3i64 : 2i64;
      else
        v19 = 1i64;
      v20 = sub_14001B440(0i64, v5, v19, a4, v18);
      if ( v20 == -1 )
        break;
      if ( !v20 )
        return i;
      v21 = i + 1;
      v5 += v20;
      if ( v20 != 4 )
        v21 = i;
    }
    *(_BYTE *)(v18 + 48) = 1;
    *(_DWORD *)(v18 + 44) = 42;
    return -1i64;
  }
  v10 = a1;
  if ( a3 )
  {
    v11 = a5;
    while ( 1 )
    {
      if ( *v5 )
        v12 = v5[1] ? (v5[2] != 0) + 3i64 : 2i64;
      else
        v12 = 1i64;
      v22 = 0;
      v13 = sub_14001B440((__int64)&v22, v5, v12, a4, v11);
      if ( v13 == -1 )
        break;
      if ( !v13 )
      {
        v5 = 0i64;
        *v10 = 0;
        goto LABEL_15;
      }
      v14 = v22;
      if ( v22 > 0xFFFF )
      {
        if ( v7 <= 1 )
          goto LABEL_15;
        v15 = v22 - 0x10000;
        v22 = v15;
        --v7;
        *v10++ = (v15 >> 10) | 0xD800;
        v14 = v15 & 0x3FF | 0xDC00;
      }
      *v10 = v14;
      v5 += v13;
      ++v10;
      if ( !--v7 )
        goto LABEL_15;
    }
    *a2 = v5;
    *(_BYTE *)(v11 + 48) = 1;
    *(_DWORD *)(v11 + 44) = 42;
    return -1i64;
  }
LABEL_15:
  *a2 = v5;
  return v10 - a1;
}


// --- Function: sub_14001B8A4 ---
__int64 __fastcall sub_14001B8A4(__int64 a1)
{
  if ( a1 )
    return *(unsigned int *)(a1 + 24);
  *(_DWORD *)sub_140012138() = 22;
  invalid_parameter_noinfo();
  return 0xFFFFFFFFi64;
}


// --- Function: sub_14001B8E4 ---
bool __fastcall sub_14001B8E4(FILE *a1)
{
  int v2; // eax

  if ( a1 == _acrt_iob_func(2u) )
    return 1;
  if ( a1 != _acrt_iob_func(1u) )
    return 0;
  v2 = sub_14001B8A4((__int64)a1);
  return isatty(v2) != 0;
}


// --- Function: sub_14001B930 ---
char __fastcall sub_14001B930(__int64 a1)
{
  LPVOID *v2; // rdi

  if ( !sub_14001B8E4((FILE *)a1) )
    return 0;
  if ( (FILE *)a1 == _acrt_iob_func(1u) )
  {
    v2 = &qword_140041D00;
  }
  else
  {
    if ( (FILE *)a1 != _acrt_iob_func(2u) )
      return 0;
    v2 = &qword_140041D08;
  }
  ++dword_1400413B8;
  if ( (*(_DWORD *)(a1 + 20) & 0x4C0) != 0 )
    return 0;
  _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x282u);
  if ( !*v2 )
  {
    *v2 = malloc_base(0x1000ui64);
    sub_140018D90(0i64);
  }
  if ( *v2 )
  {
    *(_QWORD *)(a1 + 8) = *v2;
    *(_QWORD *)a1 = *v2;
    *(_DWORD *)(a1 + 16) = 4096;
    *(_DWORD *)(a1 + 32) = 4096;
  }
  else
  {
    *(_DWORD *)(a1 + 16) = 2;
    *(_QWORD *)(a1 + 8) = a1 + 28;
    *(_QWORD *)a1 = a1 + 28;
    *(_DWORD *)(a1 + 32) = 2;
  }
  return 1;
}


// --- Function: sub_14001B9F8 ---
__int64 __fastcall sub_14001B9F8(char a1, __int64 a2, __int64 a3)
{
  __int64 result; // rax

  if ( a1 )
  {
    result = *(_DWORD *)(a2 + 20) >> 9;
    if ( (*(_DWORD *)(a2 + 20) & 0x200) != 0 )
    {
      result = sub_140013504(a2, a3);
      _InterlockedAnd((volatile signed __int32 *)(a2 + 20), 0xFFFFFD7F);
      *(_DWORD *)(a2 + 32) = 0;
      *(_QWORD *)(a2 + 8) = 0i64;
      *(_QWORD *)a2 = 0i64;
    }
  }
  return result;
}


// --- Function: sub_14001BA38 ---
__int64 __fastcall sub_14001BA38(WCHAR a1, unsigned __int16 a2)
{
  int v2; // ebx
  unsigned int v3; // eax
  WORD CharType; // [rsp+30h] [rbp+8h] BYREF
  WCHAR SrcStr; // [rsp+40h] [rbp+18h] BYREF

  v2 = a2;
  if ( a1 != 0xFFFF )
  {
    if ( a1 < 0x100u )
    {
      v3 = *((unsigned __int16 *)off_14003F1E8 + a1);
      return v2 & v3;
    }
    SrcStr = a1;
    CharType = 0;
    if ( GetStringTypeW(1u, &SrcStr, 1, &CharType) )
    {
      v3 = CharType;
      return v2 & v3;
    }
  }
  return 0i64;
}


// --- Function: sub_14001BAA4 ---
__int64 __fastcall sub_14001BAA4(int a1, int a2, struct __crt_locale_pointers *a3)
{
  __int64 v4; // rdi
  unsigned int v5; // eax
  __int64 result; // rax
  __int64 v7; // [rsp+48h] [rbp-38h] BYREF
  struct __crt_locale_pointers v8; // [rsp+50h] [rbp-30h] BYREF
  char v9; // [rsp+60h] [rbp-20h]
  WORD CharType[2]; // [rsp+68h] [rbp-18h] BYREF
  __int16 v11; // [rsp+6Ch] [rbp-14h]

  v4 = a1;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&v7, a3);
  if ( (unsigned int)(v4 + 1) <= 0x100 )
  {
    v5 = *(unsigned __int16 *)(*(_QWORD *)v8.locinfo + 2 * v4);
    goto LABEL_8;
  }
  *(_DWORD *)CharType = 0;
  v11 = 0;
  if ( (unsigned int)_acrt_GetStringTypeA(&v8, 1u, CharType, *((_DWORD *)v8.locinfo + 3), 1) )
  {
    v5 = CharType[0];
LABEL_8:
    result = a2 & v5;
    if ( v9 )
      *(_DWORD *)(v7 + 936) &= ~2u;
    return result;
  }
  if ( v9 )
    *(_DWORD *)(v7 + 936) &= ~2u;
  return 0i64;
}


// --- Function: sub_14001BBAC ---
__int64 __fastcall sub_14001BBAC(
        unsigned __int64 *a1,
        _WORD *a2,
        unsigned __int64 a3,
        __int64 a4,
        unsigned __int64 a5,
        __int64 a6)
{
  unsigned int v6; // ebx
  unsigned int v10; // er12
  unsigned int v11; // esi
  unsigned __int64 v13; // r8
  __int64 v14; // rax
  unsigned __int64 v15; // rax

  v6 = 0;
  v10 = 0;
  if ( a2 )
  {
    if ( !a3 )
    {
LABEL_5:
      v11 = 22;
      *(_BYTE *)(a6 + 48) = 1;
      *(_DWORD *)(a6 + 44) = 22;
      sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a6);
      return v11;
    }
    *a2 = 0;
  }
  else if ( a3 )
  {
    goto LABEL_5;
  }
  if ( a1 )
    *a1 = 0i64;
  v13 = a5;
  if ( a5 > a3 )
    v13 = a3;
  if ( v13 > 0x7FFFFFFF )
  {
    v11 = 22;
LABEL_24:
    *(_DWORD *)(a6 + 44) = v11;
    *(_BYTE *)(a6 + 48) = 1;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a6);
    return v11;
  }
  v14 = sub_14001BCCC(a2, a4, v13, a6);
  if ( v14 == -1 )
  {
    if ( a2 )
      *a2 = 0;
    if ( *(_BYTE *)(a6 + 48) )
      return *(unsigned int *)(a6 + 44);
    return v6;
  }
  else
  {
    v15 = v14 + 1;
    if ( a2 )
    {
      if ( v15 > a3 )
      {
        if ( a5 != -1i64 )
        {
          *a2 = 0;
          v11 = 34;
          goto LABEL_24;
        }
        v15 = a3;
        v10 = 80;
      }
      a2[v15 - 1] = 0;
    }
    if ( a1 )
      *a1 = v15;
    return v10;
  }
}


// --- Function: sub_14001BCCC ---
__int64 __fastcall sub_14001BCCC(_WORD *a1, char *a2, unsigned __int64 a3, __int64 a4)
{
  _WORD *v6; // rsi
  unsigned __int64 v7; // rdi
  __int64 result; // rax
  __int64 v9; // rax
  __int64 v10; // rcx
  __int64 v11; // rax
  __int64 v12; // rax
  int v13; // er8
  char *i; // r9
  __int64 v15; // [rsp+60h] [rbp+8h] BYREF
  char *v16; // [rsp+68h] [rbp+10h] BYREF

  v16 = a2;
  v6 = a1;
  v7 = 0i64;
  if ( a1 )
  {
    if ( !a3 )
      return 0i64;
    *a1 = 0;
  }
  if ( !a2 )
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a4);
    return -1i64;
  }
  if ( !*(_BYTE *)(a4 + 40) )
  {
    sub_140011CF0(a4);
    a2 = v16;
  }
  v9 = *(_QWORD *)(a4 + 24);
  v10 = *(unsigned int *)(v9 + 12);
  if ( (_DWORD)v10 == 65001 )
  {
    v15 = 0i64;
    return sub_14001B6EC(v6, &v16, a3, &v15, a4);
  }
  v11 = *(_QWORD *)(v9 + 312);
  if ( !v6 )
  {
    v7 = -1i64;
    if ( !v11 )
    {
      do
        ++v7;
      while ( a2[v7] );
      return v7;
    }
    v12 = (int)sub_14001FCE8(v10, 9i64, a2);
    if ( !(_DWORD)v12 )
    {
      *(_BYTE *)(a4 + 48) = 1;
      *(_DWORD *)(a4 + 44) = 42;
      return v7;
    }
    return v12 - 1;
  }
  if ( !v11 )
  {
    if ( a3 )
    {
      do
      {
        *v6 = (unsigned __int8)a2[v7];
        if ( !a2[v7] )
          break;
        ++v7;
        ++v6;
      }
      while ( v7 < a3 );
    }
    return v7;
  }
  v7 = -1i64;
  v12 = (int)sub_14001FCE8(v10, 9i64, a2);
  if ( (_DWORD)v12 )
    return v12 - 1;
  if ( GetLastError() != 122 )
    goto LABEL_19;
  v13 = a3;
  for ( i = v16; v13; ++i )
  {
    --v13;
    if ( !*i )
      break;
    if ( *(__int16 *)(**(_QWORD **)(a4 + 24) + 2i64 * (unsigned __int8)*i) < 0 && !*++i )
      goto LABEL_19;
  }
  result = (int)sub_14001FCE8(*(unsigned int *)(*(_QWORD *)(a4 + 24) + 12i64), 1i64, v16);
  if ( !(_DWORD)result )
  {
LABEL_19:
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 42;
    *v6 = 0;
    return v7;
  }
  return result;
}


// --- Function: sub_14001BEC4 ---
__int64 __fastcall sub_14001BEC4(unsigned __int64 *a1, _WORD *a2, unsigned __int64 a3, __int64 a4, unsigned __int64 a5)
{
  unsigned int v5; // edi
  int v6; // ebx
  int v7; // ebx
  __int64 v9[2]; // [rsp+30h] [rbp-40h] BYREF
  char v10; // [rsp+40h] [rbp-30h]
  __int128 v11; // [rsp+48h] [rbp-28h]
  char v12; // [rsp+58h] [rbp-18h]
  int v13; // [rsp+5Ch] [rbp-14h]
  char v14; // [rsp+60h] [rbp-10h]
  int v15; // [rsp+64h] [rbp-Ch]
  char v16; // [rsp+68h] [rbp-8h]

  v9[0] = 0i64;
  v10 = 0;
  v12 = 0;
  v14 = 0;
  v16 = 0;
  if ( !dword_1400417F8 )
  {
    v12 = 1;
    v11 = *(_OWORD *)&off_14003F458;
  }
  v5 = sub_14001BBAC(a1, a2, a3, a4, a5, (__int64)v9);
  if ( v12 == 2 )
    *(_DWORD *)(v9[0] + 936) &= ~2u;
  if ( v14 )
  {
    v6 = v13;
    *(_DWORD *)(sub_14000FA48((__int64)v9) + 32) = v6;
  }
  if ( v16 )
  {
    v7 = v15;
    *(_DWORD *)(sub_14000FA48((__int64)v9) + 36) = v7;
  }
  return v5;
}


// --- Function: sub_14001BF6C ---
__int64 __fastcall sub_14001BF6C(
        unsigned __int64 *a1,
        _BYTE *a2,
        unsigned __int64 a3,
        __int64 a4,
        unsigned __int64 a5,
        __int64 a6)
{
  unsigned int v6; // ebx
  unsigned int v10; // er12
  unsigned __int64 v11; // r8
  unsigned int v12; // esi
  __int64 v14; // rax
  unsigned __int64 v15; // rax

  v6 = 0;
  v10 = 0;
  if ( a2 )
  {
    if ( a3 )
    {
      *a2 = 0;
      goto LABEL_4;
    }
LABEL_11:
    v12 = 22;
    *(_BYTE *)(a6 + 48) = 1;
    *(_DWORD *)(a6 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a6);
    return v12;
  }
  if ( a3 )
    goto LABEL_11;
LABEL_4:
  if ( a1 )
    *a1 = 0i64;
  v11 = a5;
  if ( a5 > a3 )
    v11 = a3;
  if ( v11 > 0x7FFFFFFF )
  {
    v12 = 22;
LABEL_23:
    *(_DWORD *)(a6 + 44) = v12;
    *(_BYTE *)(a6 + 48) = 1;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a6);
    return v12;
  }
  v14 = sub_14001C080(a2, a4, v11, a6);
  if ( v14 == -1 )
  {
    if ( a2 )
      *a2 = 0;
    if ( *(_BYTE *)(a6 + 48) )
      return *(unsigned int *)(a6 + 44);
    return v6;
  }
  else
  {
    v15 = v14 + 1;
    if ( a2 )
    {
      if ( v15 > a3 )
      {
        if ( a5 != -1i64 )
        {
          *a2 = 0;
          v12 = 34;
          goto LABEL_23;
        }
        v15 = a3;
        v10 = 80;
      }
      a2[v15 - 1] = 0;
    }
    if ( a1 )
      *a1 = v15;
    return v10;
  }
}


// --- Function: sub_14001C080 ---
__int64 __fastcall sub_14001C080(__int64 a1, __int16 *a2, unsigned __int64 a3, __int64 a4)
{
  unsigned __int64 v5; // rsi
  __int64 v7; // rdi
  __int64 result; // rax
  __int64 v9; // rax
  int v10; // er10
  __int64 v11; // rcx
  __int16 v12; // ax
  __int16 *v13; // rax
  unsigned __int64 v14; // rcx
  int v15; // eax
  __int64 v16; // rcx
  int v17; // eax
  unsigned __int64 v18; // r14
  int v19; // edx
  __int64 v20; // rcx
  int v21; // eax
  int v22; // ecx
  int v23; // eax
  __int64 v24; // rdx
  __int64 v25; // rcx
  char v26; // al
  unsigned __int16 v27; // ax
  __int64 v28; // rcx
  int v29; // eax
  int v30; // [rsp+40h] [rbp-38h] BYREF
  __int16 *v31; // [rsp+48h] [rbp-30h] BYREF
  __int64 v32; // [rsp+50h] [rbp-28h] BYREF
  char v33[8]; // [rsp+58h] [rbp-20h] BYREF

  v31 = a2;
  v30 = 0;
  v5 = a3;
  v7 = 0i64;
  if ( a1 && !a3 )
    return 0i64;
  if ( !a2 )
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a4);
    return -1i64;
  }
  if ( !*(_BYTE *)(a4 + 40) )
  {
    sub_140011CF0(a4);
    a2 = v31;
  }
  v9 = *(_QWORD *)(a4 + 24);
  v10 = *(_DWORD *)(v9 + 12);
  if ( v10 == 65001 )
  {
    v32 = 0i64;
    return sub_140026414(a1, (unsigned int)&v31, v5, (unsigned int)&v32, a4);
  }
  v11 = *(_QWORD *)(v9 + 312);
  if ( !a1 )
  {
    if ( !v11 )
    {
      v27 = *a2;
      v28 = 0i64;
      if ( *a2 )
      {
        while ( v27 <= 0xFFu )
        {
          ++a2;
          ++v28;
          v27 = *a2;
          if ( !*a2 )
            return v28;
        }
        goto LABEL_18;
      }
      return v28;
    }
    v7 = -1i64;
    v29 = sub_14001FD78(v10, 0, (_DWORD)a2, -1, 0, 0, 0i64, (__int64)&v30);
    if ( v29 && !v30 )
      return v29 - 1i64;
    goto LABEL_57;
  }
  if ( !v11 )
  {
    if ( v5 )
    {
      while ( (unsigned __int16)*a2 <= 0xFFu )
      {
        *(_BYTE *)(a1 + v7) = *(_BYTE *)a2;
        v12 = *a2++;
        v31 = a2;
        if ( v12 )
        {
          if ( ++v7 < v5 )
            continue;
        }
        return v7;
      }
LABEL_18:
      *(_BYTE *)(a4 + 48) = 1;
      *(_DWORD *)(a4 + 44) = 42;
      return -1i64;
    }
    return v7;
  }
  if ( *(_DWORD *)(v9 + 8) != 1 )
  {
    v7 = -1i64;
    v17 = sub_14001FD78(v10, 0, (_DWORD)a2, -1, a1, v5, 0i64, (__int64)&v30);
    v18 = v17;
    if ( !v30 )
    {
      if ( v17 )
        return v17 - 1i64;
      if ( GetLastError() == 122 )
      {
        if ( !v5 )
          return v18;
        v19 = (int)v31;
LABEL_37:
        v20 = *(_QWORD *)(a4 + 24);
        v21 = *(_DWORD *)(v20 + 8);
        v22 = *(_DWORD *)(v20 + 12);
        if ( v21 > 5 )
          v21 = 5;
        v23 = sub_14001FD78(v22, 0, v19, 1, (unsigned int)v33, v21, 0i64, (__int64)&v30);
        if ( v23 )
        {
          if ( !v30 && v23 >= 0 )
          {
            v24 = v23;
            if ( (unsigned __int64)v23 <= 5 )
            {
              if ( v23 + v18 <= v5 )
              {
                v25 = 0i64;
                while ( 1 )
                {
                  v26 = v33[v25];
                  *(_BYTE *)(a1 + v18) = v26;
                  if ( !v26 )
                    break;
                  ++v25;
                  ++v18;
                  if ( v25 >= v24 )
                  {
                    v19 = (_DWORD)v31++ + 2;
                    if ( v18 < v5 )
                      goto LABEL_37;
                    return v18;
                  }
                }
              }
              return v18;
            }
          }
        }
      }
    }
LABEL_57:
    *(_DWORD *)(a4 + 44) = 42;
    *(_BYTE *)(a4 + 48) = 1;
    return v7;
  }
  if ( v5 )
  {
    v13 = a2;
    v14 = v5;
    while ( *v13 )
    {
      ++v13;
      if ( !--v14 )
        goto LABEL_26;
    }
    LODWORD(v5) = v13 - a2 + 1;
  }
LABEL_26:
  v15 = sub_14001FD78(v10, 0, (_DWORD)a2, v5, a1, v5, 0i64, (__int64)&v30);
  v16 = v15;
  if ( !v15 || v30 )
    goto LABEL_18;
  result = v15 - 1i64;
  if ( *(_BYTE *)(a1 + v16 - 1) )
    return v16;
  return result;
}


// --- Function: sub_14001C3C0 ---
__int64 __fastcall sub_14001C3C0(
        unsigned __int64 *a1,
        _BYTE *a2,
        unsigned __int64 a3,
        __int64 a4,
        unsigned __int64 a5,
        __int128 *a6)
{
  __int128 v6; // xmm0
  unsigned int v7; // edi
  int v8; // ebx
  int v9; // ebx
  __int64 v11[2]; // [rsp+30h] [rbp-40h] BYREF
  char v12; // [rsp+40h] [rbp-30h]
  __int128 v13; // [rsp+48h] [rbp-28h]
  char v14; // [rsp+58h] [rbp-18h]
  int v15; // [rsp+5Ch] [rbp-14h]
  char v16; // [rsp+60h] [rbp-10h]
  int v17; // [rsp+64h] [rbp-Ch]
  char v18; // [rsp+68h] [rbp-8h]

  v11[0] = 0i64;
  v12 = 0;
  v14 = 0;
  v16 = 0;
  v18 = 0;
  if ( a6 )
  {
    v6 = *a6;
  }
  else
  {
    if ( dword_1400417F8 )
      goto LABEL_6;
    v6 = *(_OWORD *)&off_14003F458;
  }
  v14 = 1;
  v13 = v6;
LABEL_6:
  v7 = sub_14001BF6C(a1, a2, a3, a4, a5, (__int64)v11);
  if ( v14 == 2 )
    *(_DWORD *)(v11[0] + 936) &= ~2u;
  if ( v16 )
  {
    v8 = v15;
    *(_DWORD *)(sub_14000FA48((__int64)v11) + 32) = v8;
  }
  if ( v18 )
  {
    v9 = v17;
    *(_DWORD *)(sub_14000FA48((__int64)v11) + 36) = v9;
  }
  return v7;
}


// --- Function: sub_14001C478 ---
__int64 __fastcall sub_14001C478(__int64 a1, unsigned int *a2, int **a3, unsigned int *a4)
{
  int *v6; // rdx
  unsigned int v7; // ebx

  sub_140022224(*a2);
  v6 = a3[1];
  if ( (*(_BYTE *)(qword_1400418D0[(__int64)**a3 >> 6] + 72i64 * (**a3 & 0x3F) + 56) & 1) != 0 )
  {
    v7 = sub_14001C5B4(**a3, v6);
  }
  else
  {
    *((_BYTE *)v6 + 48) = 1;
    v6[11] = 9;
    v7 = -1;
  }
  sub_14002224C(*a4);
  return v7;
}


// --- Function: sub_14001C4F0 ---
__int64 __fastcall sub_14001C4F0(int a1, __int64 a2)
{
  int v3; // [rsp+30h] [rbp-28h] BYREF
  int *v4[4]; // [rsp+38h] [rbp-20h] BYREF
  int v5; // [rsp+60h] [rbp+8h] BYREF
  char v6; // [rsp+70h] [rbp+18h] BYREF
  int v7; // [rsp+78h] [rbp+20h] BYREF

  v5 = a1;
  if ( a1 == -2 )
  {
    *(_BYTE *)(a2 + 56) = 1;
    *(_DWORD *)(a2 + 52) = 0;
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 9;
  }
  else
  {
    if ( a1 >= 0
      && a1 < (unsigned int)dword_140041CD0
      && (*(_BYTE *)(qword_1400418D0[(__int64)a1 >> 6] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
    {
      v4[1] = (int *)a2;
      v7 = a1;
      v3 = a1;
      v4[0] = &v5;
      return sub_14001C478((__int64)&v6, (unsigned int *)&v3, v4, (unsigned int *)&v7);
    }
    *(_BYTE *)(a2 + 56) = 1;
    *(_DWORD *)(a2 + 52) = 0;
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 9;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a2);
  }
  return 0xFFFFFFFFi64;
}


// --- Function: sub_14001C5B4 ---
__int64 __fastcall sub_14001C5B4(int a1, __int64 a2)
{
  __int64 v2; // rdi
  unsigned int LastError; // ebx
  intptr_t osfhandle; // rbx
  void *v6; // rax

  v2 = a1;
  if ( get_osfhandle(a1) == -1
    || ((_DWORD)v2 == 1 && (*(_BYTE *)(qword_1400418D0[0] + 200) & 1) != 0
     || (_DWORD)v2 == 2 && (*(_BYTE *)(qword_1400418D0[0] + 128) & 1) != 0)
    && (osfhandle = get_osfhandle(2), get_osfhandle(1) == osfhandle)
    || (v6 = (void *)get_osfhandle(v2), CloseHandle(v6)) )
  {
    LastError = 0;
  }
  else
  {
    LastError = GetLastError();
  }
  free_osfhnd((unsigned int)v2);
  *(_BYTE *)(qword_1400418D0[v2 >> 6] + 72 * (v2 & 0x3F) + 56) = 0;
  if ( !LastError )
    return 0i64;
  sub_1400120F0(LastError, a2);
  return 0xFFFFFFFFi64;
}


// --- Function: sub_14001C6A0 ---
__int64 __fastcall sub_14001C6A0(__int64 a1, unsigned int *a2, int **a3, unsigned int *a4)
{
  void *osfhandle; // rax
  unsigned int v7; // ebx
  DWORD LastError; // ebx

  sub_140022224(*a2);
  if ( (*(_BYTE *)(qword_1400418D0[(__int64)**a3 >> 6] + 72i64 * (**a3 & 0x3F) + 56) & 1) == 0 )
    goto LABEL_4;
  osfhandle = (void *)get_osfhandle(**a3);
  v7 = 0;
  if ( !FlushFileBuffers(osfhandle) )
  {
    LastError = GetLastError();
    *(_DWORD *)sub_140012114() = LastError;
LABEL_4:
    *(_DWORD *)sub_140012138() = 9;
    v7 = -1;
  }
  sub_14002224C(*a4);
  return v7;
}


// --- Function: sub_14001C7C0 ---
__int64 __fastcall sub_14001C7C0(__int64 a1, int a2, unsigned __int64 a3, unsigned int a4, __int64 a5)
{
  char *v5; // rsi
  __int64 v6; // r14
  __int64 v8; // r13
  __int64 v9; // r15
  unsigned __int64 v10; // r12
  int v11; // edi
  __int64 v12; // r10
  int v13; // ecx
  __int64 v14; // r11
  int v15; // edx
  unsigned int v16; // er12
  int v17; // edx
  __int64 v18; // r14
  _BYTE *v19; // rcx
  int v20; // er12
  __int64 v21; // r8
  __int64 v22; // r9
  __int64 v23; // rcx
  char *v24; // rdx
  __int64 i; // rdx
  __int64 v26; // r13
  __int64 v27; // r9
  unsigned int v28; // er14
  __int64 v29; // r8
  char v30; // cl
  unsigned __int64 v31; // r8
  unsigned __int8 *v32; // rdx
  __int64 v33; // r9
  DWORD v34; // eax
  DWORD v35; // er14
  HANDLE v36; // r12
  char *v37; // rsi
  __int64 v38; // r8
  __int64 v39; // r10
  __int16 v41[2]; // [rsp+48h] [rbp-71h] BYREF
  int v42; // [rsp+4Ch] [rbp-6Dh] BYREF
  DWORD NumberOfBytesWritten; // [rsp+50h] [rbp-69h] BYREF
  unsigned __int64 v44; // [rsp+58h] [rbp-61h]
  __int64 v45; // [rsp+60h] [rbp-59h]
  __int64 v46; // [rsp+68h] [rbp-51h] BYREF
  UINT ConsoleOutputCP; // [rsp+70h] [rbp-49h]
  int v48; // [rsp+74h] [rbp-45h]
  unsigned __int64 v49; // [rsp+78h] [rbp-41h]
  __int64 v50; // [rsp+80h] [rbp-39h]
  __int64 v51; // [rsp+88h] [rbp-31h] BYREF
  char *v52; // [rsp+90h] [rbp-29h] BYREF
  char *v53; // [rsp+98h] [rbp-21h] BYREF
  HANDLE hFile; // [rsp+A0h] [rbp-19h]
  __int64 v55; // [rsp+A8h] [rbp-11h]
  __int64 v56; // [rsp+B0h] [rbp-9h]
  char v57[8]; // [rsp+B8h] [rbp-1h] BYREF
  char v58[8]; // [rsp+C0h] [rbp+7h] BYREF
  char Buffer[8]; // [rsp+C8h] [rbp+Fh] BYREF

  v56 = -2i64;
  v5 = (char *)a3;
  v49 = a3;
  v6 = a2;
  v45 = a5;
  v8 = (__int64)a2 >> 6;
  v50 = v8;
  v9 = 9i64 * (a2 & 0x3F);
  hFile = *(HANDLE *)(qword_1400418D0[v8] + 72i64 * (a2 & 0x3F) + 40);
  v10 = a3 + a4;
  v44 = v10;
  ConsoleOutputCP = GetConsoleOutputCP();
  v11 = 0;
  v12 = a5;
  if ( !*(_BYTE *)(a5 + 40) )
  {
    sub_140011CF0(v45);
    v12 = v45;
  }
  v13 = *(_DWORD *)(*(_QWORD *)(v12 + 24) + 12i64);
  v48 = v13;
  *(_QWORD *)a1 = 0i64;
  *(_DWORD *)(a1 + 8) = 0;
  if ( v49 < v10 )
  {
    v14 = v6 >> 6;
    v55 = v6 >> 6;
    v15 = 0;
    while ( 1 )
    {
      LOBYTE(v41[0]) = *v5;
      v42 = 0;
      v16 = 1;
      if ( v13 == 65001 )
      {
        v17 = 0;
        v18 = 0i64;
        v19 = (_BYTE *)(qword_1400418D0[v14] + 8 * v9 + 62);
        do
        {
          if ( !*v19 )
            break;
          ++v17;
          ++v18;
          ++v19;
        }
        while ( v18 < 5 );
        if ( v18 <= 0 )
        {
          v26 = byte_14003F480[(unsigned __int8)*v5];
          v27 = v44 - (_QWORD)v5;
          if ( (int)v26 + 1 > (__int64)(v44 - (_QWORD)v5) )
          {
            if ( v27 > 0 )
            {
              v38 = 0i64;
              v39 = v50;
              do
              {
                *(_BYTE *)(v38 + 8 * v9 + qword_1400418D0[v39] + 62) = v5[v38];
                ++v11;
                ++v38;
              }
              while ( v11 < v27 );
            }
            *(_DWORD *)(a1 + 4) += v27;
            return a1;
          }
          v46 = 0i64;
          v53 = v5;
          v28 = ((_DWORD)v26 == 3) + 1;
          if ( sub_14001B6EC(&v42, &v53, v28, &v46, v12) == -1 )
            return a1;
          v5 += v26;
          v16 = v28;
          v8 = v50;
        }
        else
        {
          v20 = byte_14003F480[*(unsigned __int8 *)(qword_1400418D0[v8] + 8 * v9 + 62)] + 1;
          LODWORD(v46) = v20 - v17;
          v21 = v44 - (_QWORD)v5;
          v22 = v20 - v17;
          if ( v22 > (__int64)(v44 - (_QWORD)v5) )
          {
            if ( v21 > 0 )
            {
              v37 = &v5[-v18];
              do
              {
                *(_BYTE *)(v18 + 8 * v9 + qword_1400418D0[v8] + 62) = v37[v18];
                ++v11;
                ++v18;
              }
              while ( v11 < v21 );
            }
            *(_DWORD *)(a1 + 4) += v21;
            return a1;
          }
          v23 = 0i64;
          v24 = (char *)(qword_1400418D0[v14] + 8 * v9 + 62);
          do
            v57[v23++] = *v24++;
          while ( v23 < v18 );
          if ( v22 > 0 )
          {
            sub_140029770(&v57[v18], v5, v22);
            v12 = v45;
          }
          for ( i = 0i64; i < v18; ++i )
            *(_BYTE *)(i + 8 * v9 + qword_1400418D0[v8] + 62) = 0;
          v51 = 0i64;
          v52 = v57;
          v16 = (v20 == 4) + 1;
          if ( sub_14001B6EC(&v42, &v52, v16, &v51, v12) == -1 )
            return a1;
          v5 += (int)v46 - 1;
        }
      }
      else
      {
        v29 = qword_1400418D0[v8];
        v30 = *(_BYTE *)(v29 + 8 * v9 + 61);
        if ( (v30 & 4) != 0 )
        {
          v58[0] = *(_BYTE *)(v29 + 8 * v9 + 62);
          v58[1] = *v5;
          *(_BYTE *)(v29 + 8 * v9 + 61) = v30 & 0xFB;
          v31 = 2i64;
          v32 = (unsigned __int8 *)v58;
          goto LABEL_29;
        }
        v33 = (unsigned __int8)*v5;
        if ( *(__int16 *)(**(_QWORD **)(v12 + 24) + 2 * v33) >= 0 )
        {
          v31 = 1i64;
          v32 = (unsigned __int8 *)v5;
LABEL_29:
          if ( (unsigned int)sub_14001B290(&v42, v32, v31, v12) == -1 )
            return a1;
          goto LABEL_30;
        }
        if ( (unsigned __int64)(v5 + 1) >= v44 )
        {
          *(_BYTE *)(v29 + 8 * v9 + 62) = v33;
          *(_BYTE *)(qword_1400418D0[v8] + 8 * v9 + 61) |= 4u;
          *(_DWORD *)(a1 + 4) = v15 + 1;
          return a1;
        }
        if ( (unsigned int)sub_14001B290(&v42, (unsigned __int8 *)v5, 2ui64, v12) == -1 )
          return a1;
        ++v5;
      }
LABEL_30:
      ++v5;
      v34 = sub_14001FD78(ConsoleOutputCP, 0, (unsigned int)&v42, v16, (unsigned int)Buffer, 5, 0i64, 0i64);
      v35 = v34;
      if ( !v34 )
        return a1;
      NumberOfBytesWritten = 0;
      v36 = hFile;
      if ( !WriteFile(hFile, Buffer, v34, &NumberOfBytesWritten, 0i64) )
      {
LABEL_48:
        *(_DWORD *)a1 = GetLastError();
        return a1;
      }
      v15 = (_DWORD)v5 + *(_DWORD *)(a1 + 8) - v49;
      *(_DWORD *)(a1 + 4) = v15;
      if ( NumberOfBytesWritten < v35 )
        return a1;
      if ( LOBYTE(v41[0]) == 10 )
      {
        v41[0] = 13;
        if ( !WriteFile(v36, v41, 1u, &NumberOfBytesWritten, 0i64) )
          goto LABEL_48;
        if ( !NumberOfBytesWritten )
          return a1;
        ++*(_DWORD *)(a1 + 8);
        v15 = ++*(_DWORD *)(a1 + 4);
      }
      if ( (unsigned __int64)v5 >= v44 )
        return a1;
      v12 = v45;
      v14 = v55;
      v13 = v48;
    }
  }
  return a1;
}


// --- Function: sub_14001CFEC ---
__int64 __fastcall sub_14001CFEC(unsigned int a1, __int64 a2, unsigned int a3, __int64 a4)
{
  BOOL v8; // eax
  __int64 v9; // r15
  unsigned int v10; // er14

  if ( a1 == -2 )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    return 0xFFFFFFFFi64;
  }
  v8 = (a1 & 0x80000000) == 0 && a1 < dword_140041CD0;
  if ( !v8 || (v9 = (__int64)(int)a1 >> 6, (*(_BYTE *)(qword_1400418D0[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) == 0) )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a4);
    return 0xFFFFFFFFi64;
  }
  sub_140022224(a1);
  v10 = -1;
  if ( (*(_BYTE *)(qword_1400418D0[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
  {
    v10 = sub_14001D10C(a1, a2, a3, a4);
  }
  else
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
  }
  sub_14002224C(a1);
  return v10;
}


// --- Function: sub_14001D10C ---
__int64 __fastcall sub_14001D10C(int a1, unsigned __int16 *a2, unsigned int a3, __int64 a4)
{
  int v4; // edi
  __int64 v5; // r14
  __int64 v6; // r13
  __int64 v10; // rax
  __int64 v11; // r12
  __int64 v12; // r15
  __int64 v13; // rcx
  unsigned __int16 *v14; // r12
  unsigned __int16 *v15; // r15
  DWORD v16; // er14
  __int64 v17; // rax
  __int64 v18; // xmm0_8
  __int64 v19; // rdx
  void *v20; // rcx
  char v21; // [rsp+30h] [rbp-38h]
  __int16 v22; // [rsp+30h] [rbp-38h]
  DWORD NumberOfBytesWritten[2]; // [rsp+38h] [rbp-30h] BYREF
  int v24; // [rsp+40h] [rbp-28h]
  __int64 v25; // [rsp+48h] [rbp-20h]
  DWORD Mode[4]; // [rsp+58h] [rbp-10h] BYREF

  v4 = 0;
  v5 = a3;
  v6 = a1;
  if ( !a3 )
    return 0i64;
  if ( !a2
    || (v10 = a1 & 0x3F,
        v11 = (__int64)a1 >> 6,
        v12 = 9 * v10,
        v13 = qword_1400418D0[v11],
        v21 = *(_BYTE *)(v13 + 72 * v10 + 57),
        (unsigned __int8)(v21 - 1) <= 1u)
    && (a3 & 1) != 0 )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a4);
    return 0xFFFFFFFFi64;
  }
  if ( (*(_BYTE *)(v13 + 72 * v10 + 56) & 0x20) != 0 )
    sub_14001EB4C((unsigned int)v6, 0i64, 2i64, a4);
  v25 = 0i64;
  if ( isatty(v6) && *(char *)(qword_1400418D0[v11] + 8 * v12 + 56) < 0 )
  {
    if ( !*(_BYTE *)(a4 + 40) )
      sub_140011CF0(a4);
    if ( *(_QWORD *)(*(_QWORD *)(a4 + 24) + 312i64) || *(_BYTE *)(qword_1400418D0[v11] + 8 * v12 + 57) )
    {
      Mode[0] = 0;
      if ( GetConsoleMode(*(HANDLE *)(qword_1400418D0[v11] + 8 * v12 + 40), Mode) )
      {
        if ( v21 )
        {
          if ( v21 != 1 && v21 != 2 )
            goto LABEL_42;
          v14 = (unsigned __int16 *)((char *)a2 + v5);
          *(_QWORD *)NumberOfBytesWritten = 0i64;
          v15 = a2;
          if ( a2 < (unsigned __int16 *)((char *)a2 + v5) )
          {
            v16 = NumberOfBytesWritten[1];
            while ( 1 )
            {
              v22 = *v15;
              if ( (unsigned __int16)sub_140026568(*v15) != v22 )
                break;
              v16 += 2;
              NumberOfBytesWritten[1] = v16;
              if ( v22 == 10 )
              {
                if ( (unsigned __int16)sub_140026568(13i64) != 13 )
                  break;
                NumberOfBytesWritten[1] = ++v16;
                ++v4;
              }
              if ( ++v15 >= v14 )
                goto LABEL_40;
            }
            NumberOfBytesWritten[0] = GetLastError();
          }
          goto LABEL_40;
        }
        v17 = sub_14001C7C0((__int64)NumberOfBytesWritten, v6, (unsigned __int64)a2, v5, a4);
LABEL_29:
        v18 = *(_QWORD *)v17;
        v4 = *(_DWORD *)(v17 + 8);
LABEL_41:
        v25 = v18;
        goto LABEL_42;
      }
    }
  }
  v19 = qword_1400418D0[v6 >> 6];
  if ( *(char *)(v19 + 72 * (v6 & 0x3F) + 56) >= 0 )
  {
    v20 = *(void **)(v19 + 72 * (v6 & 0x3F) + 40);
    *(_QWORD *)NumberOfBytesWritten = 0i64;
    v24 = 0;
    if ( !WriteFile(v20, a2, v5, &NumberOfBytesWritten[1], 0i64) )
      NumberOfBytesWritten[0] = GetLastError();
    v4 = v24;
LABEL_40:
    v18 = *(_QWORD *)NumberOfBytesWritten;
    goto LABEL_41;
  }
  switch ( v21 )
  {
    case 0:
      v17 = write_text_ansi_nolock(NumberOfBytesWritten, (unsigned int)v6, a2, (unsigned int)v5);
      goto LABEL_29;
    case 1:
      v17 = write_text_utf8_nolock(NumberOfBytesWritten, (unsigned int)v6, a2, (unsigned int)v5);
      goto LABEL_29;
    case 2:
      v17 = write_text_utf16le_nolock(NumberOfBytesWritten, (unsigned int)v6, a2, (unsigned int)v5);
      goto LABEL_29;
  }
LABEL_42:
  if ( HIDWORD(v25) )
    return (unsigned int)(HIDWORD(v25) - v4);
  if ( (_DWORD)v25 )
  {
    if ( (_DWORD)v25 == 5 )
    {
      *(_BYTE *)(a4 + 48) = 1;
      *(_DWORD *)(a4 + 44) = 9;
      *(_BYTE *)(a4 + 56) = 1;
      *(_DWORD *)(a4 + 52) = 5;
    }
    else
    {
      sub_1400120F0(v25, a4);
    }
    return 0xFFFFFFFFi64;
  }
  if ( (*(_BYTE *)(qword_1400418D0[v6 >> 6] + 72 * (v6 & 0x3F) + 56) & 0x40) == 0 || *(_BYTE *)a2 != 26 )
  {
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 28;
    *(_BYTE *)(a4 + 56) = 1;
    return 0xFFFFFFFFi64;
  }
  return 0i64;
}


// --- Function: sub_14001D43C ---
__int64 __fastcall sub_14001D43C(__int64 a1)
{
  unsigned int v2; // edi
  __int64 v4; // rdi
  unsigned int v5; // ebx
  unsigned int v6; // eax
  int v7; // eax
  __int64 v8; // rbx
  _BYTE *v9; // rax
  unsigned __int8 *v10; // rax

  if ( !a1 )
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return (unsigned int)-1;
  }
  if ( (*(_DWORD *)(a1 + 20) & 0x2000) == 0 || (*(_DWORD *)(a1 + 20) & 0x1000) != 0 )
    return (unsigned int)-1;
  if ( (*(_DWORD *)(a1 + 20) & 2) != 0 )
  {
    _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x10u);
    return (unsigned int)-1;
  }
  _InterlockedOr((volatile signed __int32 *)(a1 + 20), 1u);
  if ( (*(_DWORD *)(a1 + 20) & 0x4C0) == 0 )
    sub_14001EB54(a1);
  v4 = *(_QWORD *)(a1 + 8);
  v5 = *(_DWORD *)(a1 + 32);
  *(_QWORD *)a1 = v4;
  v6 = sub_14001B8A4(a1);
  v7 = sub_14001E2BC(v6, v4, v5);
  *(_DWORD *)(a1 + 16) = v7;
  if ( (unsigned int)(v7 + 1) <= 1 )
  {
    _InterlockedOr((volatile signed __int32 *)(a1 + 20), v7 != 0 ? 16 : 8);
    *(_DWORD *)(a1 + 16) = 0;
    return (unsigned int)-1;
  }
  if ( (*(_DWORD *)(a1 + 20) & 6) == 0 )
  {
    if ( (unsigned int)sub_14001B8A4(a1) == -1 || (unsigned int)sub_14001B8A4(a1) == -2 )
    {
      v9 = &unk_14003F2B0;
    }
    else
    {
      v8 = (__int64)(int)sub_14001B8A4(a1) >> 6;
      v9 = (_BYTE *)(72 * (sub_14001B8A4(a1) & 0x3F) + qword_1400418D0[v8]);
    }
    if ( (v9[56] & 0x82) == 0x82 )
      _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x20u);
  }
  if ( *(_DWORD *)(a1 + 32) == 512 && (*(_DWORD *)(a1 + 20) & 0x40) != 0 && (*(_DWORD *)(a1 + 20) & 0x100) == 0 )
    *(_DWORD *)(a1 + 32) = 4096;
  v10 = *(unsigned __int8 **)a1;
  --*(_DWORD *)(a1 + 16);
  v2 = *v10;
  *(_QWORD *)a1 = v10 + 1;
  return v2;
}


// --- Function: sub_14001D5A8 ---
__int64 __fastcall sub_14001D5A8(FILE *Stream, __int64 a2)
{
  __int64 v5; // rdi

  if ( Stream )
  {
    lock_file(Stream);
    v5 = sub_14001D614(Stream, a2);
    unlock_file(Stream);
    return v5;
  }
  else
  {
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a2);
    return -1i64;
  }
}


// --- Function: sub_14001D614 ---
__int64 __fastcall sub_14001D614(__int64 a1, __int64 a2)
{
  unsigned int v5; // eax
  __int64 v6; // rsi
  __int64 v7; // r11
  __int64 *v8; // r8
  unsigned __int64 v9; // r10
  __int64 v10; // rcx
  __int64 v11; // rdx
  char v12; // si
  __int64 v13; // rax
  __int64 v14; // r10

  if ( !a1 )
  {
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 22;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a2);
    return -1i64;
  }
  v5 = sub_14001B8A4(a1);
  v6 = (int)v5;
  if ( *(int *)(a1 + 16) < 0 )
    *(_DWORD *)(a1 + 16) = 0;
  v7 = sub_14001EAA8(v5, 0i64, 1i64, a2);
  if ( v7 < 0 )
    return -1i64;
  if ( (*(_DWORD *)(a1 + 20) & 0xC0) == 0 )
    return v7 - *(int *)(a1 + 16);
  v8 = qword_1400418D0;
  v9 = *(_QWORD *)a1 - *(_QWORD *)(a1 + 8);
  v10 = v6 >> 6;
  v11 = 9 * (v6 & 0x3F);
  v12 = *(_BYTE *)(qword_1400418D0[v6 >> 6] + 72 * (v6 & 0x3F) + 57);
  if ( (*(_DWORD *)(a1 + 20) & 3) != 0 )
  {
    if ( v12 == 1 && (*(_BYTE *)(qword_1400418D0[v10] + 8 * v11 + 61) & 2) != 0 )
      return sub_14001D8C0(a1, v7, a2);
    if ( *(char *)(qword_1400418D0[v10] + 8 * v11 + 56) < 0 )
    {
      LOBYTE(v8) = v12;
      v13 = sub_14001DA48(*(_QWORD *)(a1 + 8), *(_QWORD *)a1, v8);
      v9 = v13 + v14;
    }
  }
  else if ( (*(_DWORD *)(a1 + 20) & 4) == 0 )
  {
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 22;
    return -1i64;
  }
  if ( !v7 )
    return v9;
  if ( (*(_DWORD *)(a1 + 20) & 1) != 0 )
    return sub_14001D764(a1, v7, v9, a2);
  if ( v12 == 1 )
    v9 >>= 1;
  return v9 + v7;
}


// --- Function: sub_14001D764 ---
__int64 __fastcall sub_14001D764(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  unsigned int v6; // er12
  __int64 v7; // rdi
  __int64 v8; // rcx
  __int64 v9; // r13
  __int64 v10; // rax
  char v11; // si
  __int64 result; // rax
  __int64 v13; // rbp
  __int64 v14; // rax
  __int64 v15; // r8
  __int64 v16; // rdx
  bool v17; // zf
  __int64 v18; // [rsp+60h] [rbp+8h]

  v6 = sub_14001B8A4(a1);
  v7 = 0i64;
  v8 = v6 & 0x3F;
  v18 = (__int64)(int)v6 >> 6;
  v9 = 9 * v8;
  v10 = qword_1400418D0[v18];
  v11 = *(_BYTE *)(v10 + 72 * v8 + 57);
  if ( !*(_DWORD *)(a1 + 16) )
    return a2;
  v13 = *(_QWORD *)a1 + *(int *)(a1 + 16) - *(_QWORD *)(a1 + 8);
  if ( *(char *)(v10 + 72 * v8 + 56) < 0 )
  {
    if ( sub_14001EAA8(v6, 0i64, 2i64, a4) == a2 )
    {
      LOBYTE(v15) = v11;
      v16 = sub_14001DA48(*(_QWORD *)(a1 + 8), *(_QWORD *)(a1 + 8) + v13, v15) + v13;
      v17 = (*(_DWORD *)(a1 + 20) & 0x20) == 0;
    }
    else
    {
      result = sub_14001EAA8(v6, a2, 0i64, a4);
      if ( result == -1 )
        return result;
      v16 = 512i64;
      if ( v13 > 512 || (*(_DWORD *)(a1 + 20) & 0x40) == 0 || (*(_DWORD *)(a1 + 20) & 0x100) != 0 )
        v16 = *(int *)(a1 + 32);
      v17 = (*(_BYTE *)(qword_1400418D0[v18] + 8 * v9 + 56) & 4) == 0;
    }
    if ( !v17 )
    {
      LOBYTE(v7) = (unsigned __int8)(v11 - 1) <= 1u;
      v16 += v7 + 1;
    }
    v14 = v16;
  }
  else
  {
    v14 = *(_QWORD *)a1 + *(int *)(a1 + 16) - *(_QWORD *)(a1 + 8);
  }
  return a2 + a3 / ((v11 == 1) + 1i64) - v14 / ((v11 == 1) + 1i64);
}


// --- Function: sub_14001D8C0 ---
__int64 __fastcall sub_14001D8C0(__int64 a1, __int64 a2, __int64 a3)
{
  unsigned int v6; // eax
  __int64 v7; // rdi
  unsigned int v8; // er14
  __int64 v10; // kr00_8
  __int64 v11; // rbx
  __int64 v12; // rsi
  __int64 v13; // r13
  __int64 v14; // rcx
  char *v15; // rdx
  char *v16; // rcx
  DWORD NumberOfBytesRead; // [rsp+30h] [rbp-1058h] BYREF
  char Buffer[4096]; // [rsp+40h] [rbp-1048h] BYREF

  v6 = sub_14001B8A4(a1);
  v7 = 0i64;
  v8 = v6;
  if ( !*(_DWORD *)(a1 + 16) )
    return a2;
  v10 = *(_QWORD *)a1 - *(_QWORD *)(a1 + 8);
  v11 = (__int64)(int)v6 >> 6;
  v12 = v10 / 2;
  v13 = sub_14001EAA8(v6, *(_QWORD *)(qword_1400418D0[v11] + 72i64 * (v6 & 0x3F) + 48), 0i64, a3);
  v14 = qword_1400418D0[v11];
  if ( v13 != *(_QWORD *)(v14 + 72i64 * (v8 & 0x3F) + 48) )
    return -1i64;
  NumberOfBytesRead = 0;
  if ( !ReadFile(*(HANDLE *)(v14 + 72i64 * (v8 & 0x3F) + 40), Buffer, 0x1000u, &NumberOfBytesRead, 0i64)
    || sub_14001EAA8(v8, a2, 0i64, a3) < 0
    || v12 > NumberOfBytesRead )
  {
    return -1i64;
  }
  v15 = &Buffer[NumberOfBytesRead];
  v16 = Buffer;
  if ( v12 )
  {
    do
    {
      if ( v16 >= v15 )
        break;
      if ( *v16 == 13 )
      {
        if ( v16 < v15 - 1 && v16[1] == 10 )
          ++v16;
      }
      else
      {
        v16 += byte_14003F480[(unsigned __int8)*v16];
      }
      ++v7;
      ++v16;
    }
    while ( v7 != v12 );
  }
  return v16 - Buffer + v13;
}


// --- Function: sub_14001DA48 ---
__int64 __fastcall sub_14001DA48(_BYTE *a1, _BYTE *a2, char a3)
{
  _BYTE *v3; // r9
  __int64 v4; // r8
  __int64 v5; // rax
  __int64 v7; // r8
  __int64 v8; // rcx

  v3 = a1;
  if ( (unsigned __int8)(a3 - 1) > 1u )
  {
    v7 = 0i64;
    if ( a1 != a2 )
    {
      do
      {
        v8 = v7 + 1;
        if ( *v3 != 10 )
          v8 = v7;
        ++v3;
        v7 = v8;
      }
      while ( v3 != a2 );
    }
    return v7;
  }
  else
  {
    v4 = 0i64;
    if ( a1 != a2 )
    {
      do
      {
        v5 = v4 + 1;
        if ( *(_WORD *)v3 != 10 )
          v5 = v4;
        v3 += 2;
        v4 = v5;
      }
      while ( v3 != a2 );
    }
    return 2 * v4;
  }
}


// --- Function: sub_14001DAA0 ---
__int64 __fastcall sub_14001DAA0(FILE *a1)
{
  __int64 v1; // rdi
  int v2; // ebx
  int v3; // ebx
  __int64 v5[2]; // [rsp+20h] [rbp-40h] BYREF
  char v6; // [rsp+30h] [rbp-30h]
  __int128 v7; // [rsp+38h] [rbp-28h]
  char v8; // [rsp+48h] [rbp-18h]
  int v9; // [rsp+4Ch] [rbp-14h]
  char v10; // [rsp+50h] [rbp-10h]
  int v11; // [rsp+54h] [rbp-Ch]
  char v12; // [rsp+58h] [rbp-8h]

  v5[0] = 0i64;
  v6 = 0;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  if ( !dword_1400417F8 )
  {
    v8 = 1;
    v7 = *(_OWORD *)&off_14003F458;
  }
  v1 = sub_14001D5A8(a1, (__int64)v5);
  if ( v8 == 2 )
    *(_DWORD *)(v5[0] + 936) &= ~2u;
  if ( v10 )
  {
    v2 = v9;
    *(_DWORD *)(sub_14000FA48((__int64)v5) + 32) = v2;
  }
  if ( v12 )
  {
    v3 = v11;
    *(_DWORD *)(sub_14000FA48((__int64)v5) + 36) = v3;
  }
  return v1;
}


// --- Function: sub_14001DB3C ---
// attributes: thunk
__int64 __fastcall sub_14001DB3C(__int64 a1, __int64 a2)
{
  return sub_14001D614(a1, a2);
}


// --- Function: sub_14001DB44 ---
bool __fastcall sub_14001DB44(char a1, __int64 a2, __int64 a3)
{
  unsigned int v5; // eax
  int v6; // ebp
  __int64 v7; // rdx
  signed int v8; // edi
  bool v9; // zf
  _BYTE *v10; // rdx
  char v12; // [rsp+30h] [rbp+8h] BYREF

  v12 = a1;
  v5 = sub_14001B8A4(a2);
  if ( (*(_DWORD *)(a2 + 20) & 0xC0) == 0 )
    return (unsigned int)sub_14001CFEC(v5, (__int64)&v12, 1u, a3) == 1;
  v6 = 0;
  v7 = *(_QWORD *)(a2 + 8);
  v8 = *(_DWORD *)a2 - *(_DWORD *)(a2 + 8);
  *(_QWORD *)a2 = v7 + 1;
  *(_DWORD *)(a2 + 16) = *(_DWORD *)(a2 + 32) - 1;
  if ( v8 <= 0 )
  {
    if ( v5 + 2 <= 1 )
      v10 = &unk_14003F2B0;
    else
      v10 = (_BYTE *)(qword_1400418D0[(__int64)(int)v5 >> 6] + 72i64 * (v5 & 0x3F));
    if ( (v10[56] & 0x20) != 0 && sub_14001EA0C(v5, 0i64, 2i64) == -1 )
    {
      _InterlockedOr((volatile signed __int32 *)(a2 + 20), 0x10u);
      return 1;
    }
  }
  else
  {
    v6 = sub_14001CFEC(v5, v7, v8, a3);
  }
  v9 = v6 == v8;
  **(_BYTE **)(a2 + 8) = v12;
  return v9;
}


// --- Function: sub_14001DC3C ---
bool __fastcall sub_14001DC3C(__int64 a1)
{
  void *osfhandle; // rax
  void *v3; // rbx
  LARGE_INTEGER FileSize; // [rsp+30h] [rbp+8h] BYREF
  LARGE_INTEGER NewFilePointer; // [rsp+38h] [rbp+10h] BYREF

  if ( (*(_DWORD *)(a1 + 20) & 8) != 0 )
    return 1;
  if ( (*(_DWORD *)(a1 + 20) & 0xC0) != 0 && *(_QWORD *)a1 == *(_QWORD *)(a1 + 8) )
    return 0;
  osfhandle = (void *)get_osfhandle(*(_DWORD *)(a1 + 24));
  v3 = osfhandle;
  if ( osfhandle == (void *)-1i64 )
    return 0;
  NewFilePointer.QuadPart = 0i64;
  if ( !SetFilePointerEx(osfhandle, 0i64, &NewFilePointer, 1u) )
    return 0;
  FileSize.QuadPart = 0i64;
  if ( !GetFileSizeEx(v3, &FileSize) )
    return 0;
  return NewFilePointer.QuadPart == FileSize.QuadPart;
}


// --- Function: sub_14001DCC4 ---
__int64 __fastcall sub_14001DCC4(unsigned __int8 a1, __int64 a2, __int64 a3)
{
  bool v7; // al

  sub_14001B8A4(a2);
  if ( (*(_DWORD *)(a2 + 20) & 6) == 0 )
  {
    *(_DWORD *)(a3 + 44) = 9;
LABEL_3:
    *(_BYTE *)(a3 + 48) = 1;
LABEL_4:
    _InterlockedOr((volatile signed __int32 *)(a2 + 20), 0x10u);
    return 0xFFFFFFFFi64;
  }
  if ( (*(_DWORD *)(a2 + 20) & 0x1000) != 0 )
  {
    *(_DWORD *)(a3 + 44) = 34;
    goto LABEL_3;
  }
  if ( (*(_DWORD *)(a2 + 20) & 1) != 0 )
  {
    v7 = sub_14001DC3C(a2);
    *(_DWORD *)(a2 + 16) = 0;
    if ( !v7 )
      goto LABEL_4;
    *(_QWORD *)a2 = *(_QWORD *)(a2 + 8);
    _InterlockedAnd((volatile signed __int32 *)(a2 + 20), 0xFFFFFFFE);
  }
  _InterlockedOr((volatile signed __int32 *)(a2 + 20), 2u);
  _InterlockedAnd((volatile signed __int32 *)(a2 + 20), 0xFFFFFFF7);
  *(_DWORD *)(a2 + 16) = 0;
  if ( (*(_DWORD *)(a2 + 20) & 0x4C0) == 0 && !sub_14001B8E4((FILE *)a2) )
    sub_14001EB54(a2);
  if ( !sub_14001DB44(a1, a2, a3) )
    goto LABEL_4;
  return a1;
}


// --- Function: sub_14001DD90 ---
__int64 __fastcall sub_14001DD90(int a1, __int16 *a2, __int64 a3)
{
  __int64 v3; // r15
  __int64 v4; // rdi
  __int64 v5; // r12
  __int64 v7; // rbp
  __int64 v8; // rax
  void *v9; // r10
  __int16 *v10; // r8
  __int16 *v11; // rax
  __int16 *v12; // rbx
  __int16 v13; // dx
  __int16 *v14; // rcx
  __int64 v15; // rcx
  char v16; // al
  __int16 Buffer; // [rsp+70h] [rbp+8h] BYREF
  __int16 v19; // [rsp+78h] [rbp+10h]
  DWORD NumberOfBytesRead; // [rsp+80h] [rbp+18h] BYREF

  v3 = a1;
  v4 = 0i64;
  v5 = (__int64)a1 >> 6;
  v7 = 9i64 * (a1 & 0x3F);
  v8 = qword_1400418D0[v5];
  v9 = *(void **)(v8 + 72i64 * (a1 & 0x3F) + 40);
  if ( a3 && *a2 == 10 )
    *(_BYTE *)(v8 + 72i64 * (a1 & 0x3F) + 56) |= 4u;
  else
    *(_BYTE *)(v8 + 72i64 * (a1 & 0x3F) + 56) &= ~4u;
  v10 = &a2[a3];
  v11 = a2;
  v12 = a2;
  if ( a2 >= v10 )
    return 2 * (unsigned int)(v12 - a2);
  while ( 1 )
  {
    v13 = *v11;
    if ( *v11 == 26 )
    {
      v15 = qword_1400418D0[v3 >> 6];
      v16 = *(_BYTE *)(v15 + 72 * (v3 & 0x3F) + 56);
      if ( (v16 & 0x40) == 0 )
      {
        *(_BYTE *)(v15 + 72 * (v3 & 0x3F) + 56) = v16 | 2;
        return 2 * (unsigned int)(v12 - a2);
      }
      *v12 = 26;
      goto LABEL_29;
    }
    v14 = v11 + 1;
    if ( v13 != 13 )
    {
LABEL_11:
      ++v11;
      goto LABEL_12;
    }
    if ( v14 >= v10 )
      break;
    if ( *v14 != 10 )
      goto LABEL_11;
    v11 += 2;
    v13 = 10;
LABEL_12:
    *v12++ = v13;
    if ( v11 >= v10 )
      return 2 * (unsigned int)(v12 - a2);
  }
  Buffer = 0;
  NumberOfBytesRead = 0;
  if ( !ReadFile(v9, &Buffer, 2u, &NumberOfBytesRead, 0i64) || !NumberOfBytesRead )
  {
LABEL_25:
    *v12 = 13;
    goto LABEL_29;
  }
  if ( (*(_BYTE *)(qword_1400418D0[v5] + 8 * v7 + 56) & 0x48) == 0 )
  {
    if ( Buffer == 10 && v12 == a2 )
      goto LABEL_18;
    sub_14001EAB0((unsigned int)v3, -2i64, 1i64);
    if ( Buffer == 10 )
      return 2 * (unsigned int)(v12 - a2);
    goto LABEL_25;
  }
  if ( Buffer == 10 )
  {
LABEL_18:
    *v12 = 10;
    goto LABEL_29;
  }
  v19 = Buffer;
  *v12 = 13;
  do
  {
    *(_BYTE *)(qword_1400418D0[v3 >> 6] + 72 * (v3 & 0x3F) + v4 + 58) = *((_BYTE *)&v19 + v4);
    ++v4;
  }
  while ( v4 < 2 );
  *(_BYTE *)(qword_1400418D0[v3 >> 6] + 72 * (v3 & 0x3F) + 60) = 10;
LABEL_29:
  ++v12;
  return 2 * (unsigned int)(v12 - a2);
}


// --- Function: sub_14001DF8C ---
__int64 __fastcall sub_14001DF8C(int a1, unsigned __int8 *a2, __int64 a3)
{
  __int64 v3; // rbp
  __int64 v4; // r15
  __int64 v5; // r14
  __int64 v7; // rax
  void *v8; // r10
  unsigned __int8 *v9; // r9
  unsigned __int8 *v10; // rax
  unsigned __int8 *v11; // rbx
  unsigned __int8 v12; // cl
  unsigned __int8 *v13; // rdx
  char v14; // cl
  __int64 v15; // r8
  char v16; // al
  unsigned int v17; // ebx
  __int64 result; // rax
  unsigned __int8 *v19; // rcx
  char *v20; // rbx
  unsigned int i; // er8
  __int64 v22; // rdx
  __int64 v23; // r9
  char v24; // dl
  char v25; // dl
  int v26; // ebx
  int v27; // er9
  unsigned int LastError; // eax
  char Buffer; // [rsp+70h] [rbp+8h] BYREF
  DWORD NumberOfBytesRead; // [rsp+78h] [rbp+10h] BYREF

  v3 = a1;
  v4 = (__int64)a1 >> 6;
  v5 = a1 & 0x3F;
  v7 = qword_1400418D0[v4];
  v8 = *(void **)(v7 + 72 * v5 + 40);
  if ( a3 && *a2 == 10 )
    *(_BYTE *)(v7 + 72 * v5 + 56) |= 4u;
  else
    *(_BYTE *)(v7 + 72 * v5 + 56) &= ~4u;
  v9 = &a2[a3];
  v10 = a2;
  v11 = a2;
  if ( a2 >= &a2[a3] )
    goto LABEL_29;
  while ( 1 )
  {
    v12 = *v10;
    if ( *v10 == 26 )
    {
      v15 = qword_1400418D0[v4];
      v16 = *(_BYTE *)(v15 + 72 * v5 + 56);
      if ( (v16 & 0x40) == 0 )
      {
        *(_BYTE *)(v15 + 72 * v5 + 56) = v16 | 2;
        goto LABEL_29;
      }
      *v11 = 26;
      goto LABEL_28;
    }
    v13 = v10 + 1;
    if ( v12 != 13 )
    {
LABEL_11:
      *v11 = v12;
      ++v10;
      goto LABEL_12;
    }
    if ( v13 >= v9 )
      break;
    if ( *v13 != 10 )
      goto LABEL_11;
    v10 += 2;
    *v11 = 10;
LABEL_12:
    ++v11;
    if ( v10 >= v9 )
      goto LABEL_29;
  }
  Buffer = 0;
  NumberOfBytesRead = 0;
  if ( ReadFile(v8, &Buffer, 1u, &NumberOfBytesRead, 0i64) && NumberOfBytesRead )
  {
    if ( (*(_BYTE *)(qword_1400418D0[v4] + 72 * v5 + 56) & 0x48) != 0 )
    {
      v14 = Buffer;
      if ( Buffer == 10 )
      {
LABEL_18:
        *v11 = 10;
        goto LABEL_28;
      }
      *v11 = 13;
      *(_BYTE *)(qword_1400418D0[v4] + 72 * v5 + 58) = v14;
    }
    else
    {
      if ( Buffer == 10 && v11 == a2 )
        goto LABEL_18;
      sub_14001EAB0((unsigned int)v3, -1i64, 1i64);
      if ( Buffer == 10 )
        goto LABEL_29;
      *v11 = 13;
    }
  }
  else
  {
    *v11 = 13;
  }
LABEL_28:
  LODWORD(v11) = (_DWORD)v11 + 1;
LABEL_29:
  v17 = (_DWORD)v11 - (_DWORD)a2;
  if ( !v17 )
    return 0i64;
  if ( !*(_BYTE *)(qword_1400418D0[v4] + 72 * v5 + 57) )
    return v17;
  v19 = &a2[v17];
  v20 = (char *)(v19 - 1);
  if ( (*(v19 - 1) & 0x80u) == 0 )
  {
    LODWORD(v20) = (_DWORD)v19;
    goto LABEL_52;
  }
  for ( i = 1; !byte_14003F480[(unsigned __int8)*v20] && i <= 4 && v20 >= (char *)a2; ++i )
    --v20;
  v22 = (unsigned __int8)*v20;
  if ( !byte_14003F480[v22] )
  {
    *(_DWORD *)sub_140012138() = 42;
    return 0xFFFFFFFFi64;
  }
  if ( byte_14003F480[v22] + 1 == i )
  {
    LODWORD(v20) = i + (_DWORD)v20;
  }
  else
  {
    v23 = qword_1400418D0[v3 >> 6];
    if ( (*(_BYTE *)(v23 + 72 * (v3 & 0x3F) + 56) & 0x48) != 0 )
    {
      ++v20;
      *(_BYTE *)(v23 + 72 * (v3 & 0x3F) + 58) = v22;
      if ( i >= 2 )
      {
        v24 = *v20++;
        *(_BYTE *)(qword_1400418D0[v3 >> 6] + 72 * (v3 & 0x3F) + 59) = v24;
      }
      if ( i == 3 )
      {
        v25 = *v20;
        LODWORD(v20) = (_DWORD)v20 + 1;
        *(_BYTE *)(qword_1400418D0[v3 >> 6] + 72 * (v3 & 0x3F) + 60) = v25;
      }
      LODWORD(v20) = (_DWORD)v20 - i;
    }
    else
    {
      sub_14001EAB0((unsigned int)v3, -i, 1i64);
    }
  }
LABEL_52:
  v26 = (_DWORD)v20 - (_DWORD)a2;
  v27 = sub_14001FCE8(65001i64, 0i64, a2);
  if ( v27 )
  {
    result = (unsigned int)(2 * v27);
    *(_BYTE *)(qword_1400418D0[v3 >> 6] + 72 * (v3 & 0x3F) + 61) = *(_BYTE *)(qword_1400418D0[v3 >> 6]
                                                                            + 72 * (v3 & 0x3F)
                                                                            + 61) & 0xFD | (v26 != v27 ? 2 : 0);
  }
  else
  {
    LastError = GetLastError();
    sub_1400120C8(LastError);
    return 0xFFFFFFFFi64;
  }
  return result;
}


// --- Function: sub_14001E2BC ---
__int64 __fastcall sub_14001E2BC(unsigned int a1, __int64 a2, unsigned int a3)
{
  BOOL v7; // eax
  __int64 v8; // r15
  unsigned int nolock; // ebx

  if ( a1 == -2 )
  {
    *(_DWORD *)sub_140012114() = 0;
    *(_DWORD *)sub_140012138() = 9;
    return 0xFFFFFFFFi64;
  }
  v7 = (a1 & 0x80000000) == 0 && a1 < dword_140041CD0;
  if ( !v7 || (v8 = (__int64)(int)a1 >> 6, (*(_BYTE *)(qword_1400418D0[v8] + 72i64 * (a1 & 0x3F) + 56) & 1) == 0) )
  {
    *(_DWORD *)sub_140012114() = 0;
    *(_DWORD *)sub_140012138() = 9;
LABEL_10:
    invalid_parameter_noinfo();
    return 0xFFFFFFFFi64;
  }
  if ( a3 > 0x7FFFFFFF )
  {
    *(_DWORD *)sub_140012114() = 0;
    *(_DWORD *)sub_140012138() = 22;
    goto LABEL_10;
  }
  sub_140022224(a1);
  nolock = -1;
  if ( (*(_BYTE *)(qword_1400418D0[v8] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
  {
    nolock = read_nolock(a1, a2, a3);
  }
  else
  {
    *(_DWORD *)sub_140012138() = 9;
    *(_DWORD *)sub_140012114() = 0;
  }
  sub_14002224C(a1);
  return nolock;
}


// --- Function: sub_14001E95C ---
LARGE_INTEGER __fastcall sub_14001E95C(int a1, LARGE_INTEGER a2, DWORD a3, __int64 a4)
{
  __int64 v4; // rdi
  void *osfhandle; // rax
  LARGE_INTEGER result; // rax
  unsigned int LastError; // eax
  LARGE_INTEGER NewFilePointer; // [rsp+20h] [rbp-18h] BYREF

  v4 = a1;
  osfhandle = (void *)get_osfhandle(a1);
  if ( osfhandle == (void *)-1i64 )
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    return (LARGE_INTEGER)-1i64;
  }
  NewFilePointer.QuadPart = 0i64;
  if ( !SetFilePointerEx(osfhandle, a2, &NewFilePointer, a3) )
  {
    LastError = GetLastError();
    sub_1400120F0(LastError, a4);
    return (LARGE_INTEGER)-1i64;
  }
  result = NewFilePointer;
  if ( NewFilePointer.QuadPart == -1 )
    return (LARGE_INTEGER)-1i64;
  *(_BYTE *)(qword_1400418D0[v4 >> 6] + 72 * (v4 & 0x3F) + 56) &= ~2u;
  return result;
}


// --- Function: sub_14001EA0C ---
__int64 __fastcall sub_14001EA0C(__int64 a1, __int64 a2, __int64 a3)
{
  __int64 v3; // rdi
  int v4; // ebx
  int v5; // ebx
  __int64 v7[2]; // [rsp+20h] [rbp-40h] BYREF
  char v8; // [rsp+30h] [rbp-30h]
  __int128 v9; // [rsp+38h] [rbp-28h]
  char v10; // [rsp+48h] [rbp-18h]
  int v11; // [rsp+4Ch] [rbp-14h]
  char v12; // [rsp+50h] [rbp-10h]
  int v13; // [rsp+54h] [rbp-Ch]
  char v14; // [rsp+58h] [rbp-8h]

  v7[0] = 0i64;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  v14 = 0;
  if ( !dword_1400417F8 )
  {
    v10 = 1;
    v9 = *(_OWORD *)&off_14003F458;
  }
  v3 = sub_14001E83C(a1, a2, a3, v7);
  if ( v10 == 2 )
    *(_DWORD *)(v7[0] + 936) &= ~2u;
  if ( v12 )
  {
    v4 = v11;
    *(_DWORD *)(sub_14000FA48((__int64)v7) + 32) = v4;
  }
  if ( v14 )
  {
    v5 = v13;
    *(_DWORD *)(sub_14000FA48((__int64)v7) + 36) = v5;
  }
  return v3;
}


// --- Function: sub_14001EAA8 ---
// attributes: thunk
__int64 __fastcall sub_14001EAA8(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  return sub_14001E83C(a1, a2, a3, a4);
}


// --- Function: sub_14001EAB0 ---
LARGE_INTEGER __fastcall sub_14001EAB0(int a1, LARGE_INTEGER a2, DWORD a3)
{
  LARGE_INTEGER v3; // rdi
  int v4; // ebx
  int v5; // ebx
  __int64 v7[2]; // [rsp+20h] [rbp-40h] BYREF
  char v8; // [rsp+30h] [rbp-30h]
  __int128 v9; // [rsp+38h] [rbp-28h]
  char v10; // [rsp+48h] [rbp-18h]
  int v11; // [rsp+4Ch] [rbp-14h]
  char v12; // [rsp+50h] [rbp-10h]
  int v13; // [rsp+54h] [rbp-Ch]
  char v14; // [rsp+58h] [rbp-8h]

  v7[0] = 0i64;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  v14 = 0;
  if ( !dword_1400417F8 )
  {
    v10 = 1;
    v9 = *(_OWORD *)&off_14003F458;
  }
  v3 = sub_14001E95C(a1, a2, a3, (__int64)v7);
  if ( v10 == 2 )
    *(_DWORD *)(v7[0] + 936) &= ~2u;
  if ( v12 )
  {
    v4 = v11;
    *(_DWORD *)(sub_14000FA48((__int64)v7) + 32) = v4;
  }
  if ( v14 )
  {
    v5 = v13;
    *(_DWORD *)(sub_14000FA48((__int64)v7) + 36) = v5;
  }
  return v3;
}


// --- Function: sub_14001EB4C ---
// attributes: thunk
LARGE_INTEGER __fastcall sub_14001EB4C(int a1, LARGE_INTEGER a2, DWORD a3, __int64 a4)
{
  return sub_14001E95C(a1, a2, a3, a4);
}


// --- Function: sub_14001EB54 ---
__int64 __fastcall sub_14001EB54(__int64 a1)
{
  int v2; // edi
  __int64 result; // rax

  ++dword_1400413B8;
  v2 = 4096;
  *(_QWORD *)(a1 + 8) = calloc_base(0x1000ui64, 1ui64);
  sub_140018D90(0i64);
  if ( *(_QWORD *)(a1 + 8) )
  {
    _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x40u);
  }
  else
  {
    _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x400u);
    v2 = 2;
    *(_QWORD *)(a1 + 8) = a1 + 28;
  }
  *(_DWORD *)(a1 + 32) = v2;
  result = *(_QWORD *)(a1 + 8);
  *(_DWORD *)(a1 + 16) = 0;
  *(_QWORD *)a1 = result;
  return result;
}


// --- Function: sub_14001EBC0 ---
__int64 __fastcall sub_14001EBC0(struct __crt_locale_pointers *a1, __int64 a2, LCTYPE a3, int a4, int a5)
{
  int v8; // er12
  int v9; // eax
  unsigned int v10; // edi
  unsigned int v11; // edi
  unsigned __int64 v12; // rcx
  unsigned __int64 v13; // rdx
  __int64 v14; // rax
  void *v15; // rsp
  WCHAR *v16; // rbx
  WCHAR *v17; // rax
  __int64 v19; // [rsp+0h] [rbp-40h] BYREF
  int v20; // [rsp+40h] [rbp+0h] BYREF
  __int64 v21[3]; // [rsp+48h] [rbp+8h] BYREF
  char v22; // [rsp+60h] [rbp+20h]

  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)v21, a1);
  v8 = *(_DWORD *)(v21[1] + 12);
  v9 = sub_140019280(a2, a3, 0i64, 0);
  v10 = v9;
  if ( !v9 )
  {
    v11 = 0;
    goto LABEL_19;
  }
  v12 = 2i64 * v9 + 16;
  v13 = v12 & -(__int64)(2i64 * v9 < v12);
  if ( !v13 )
  {
    v16 = 0i64;
    goto LABEL_16;
  }
  if ( v13 <= 0x400 )
  {
    v14 = v13 + 15;
    if ( v13 + 15 <= v13 )
      v14 = 0xFFFFFFFFFFFFFF0i64;
    v15 = alloca(v14 & 0xFFFFFFFFFFFFFFF0ui64);
    v16 = (WCHAR *)&v20;
    if ( &v19 == (__int64 *)-64i64 )
    {
LABEL_16:
      v11 = 0;
      if ( !v16 )
        goto LABEL_19;
      goto LABEL_17;
    }
    v20 = 52428;
    goto LABEL_11;
  }
  v17 = (WCHAR *)malloc_base(v12 & -(__int64)(2i64 * v9 < v12));
  v16 = v17;
  if ( v17 )
  {
    *(_DWORD *)v17 = 56797;
LABEL_11:
    v16 += 8;
  }
  if ( !v16 || !sub_140019280(a2, a3, v16, v10) )
    goto LABEL_16;
  v11 = sub_14001FD78(v8, 0, (_DWORD)v16, -1, a4 & (unsigned int)-(a5 != 0), a5, 0i64, 0i64);
LABEL_17:
  if ( *((_DWORD *)v16 - 4) == 56797 )
    sub_140018D90(v16 - 8);
LABEL_19:
  if ( v22 )
    *(_DWORD *)(v21[0] + 936) &= ~2u;
  return v11;
}


// --- Function: sub_14001F460 ---
__int64 __fastcall sub_14001F460(_WORD *a1, __int64 a2, __int64 a3)
{
  _WORD *v3; // r9
  __int64 v5; // r8
  __int16 v6; // ax

  v3 = a1;
  if ( !a1 || !a2 )
    goto LABEL_5;
  if ( !a3 )
  {
    *a1 = 0;
LABEL_5:
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 22i64;
  }
  v5 = a3 - (_QWORD)a1;
  while ( 1 )
  {
    v6 = *(_WORD *)((char *)a1 + v5);
    *a1++ = v6;
    if ( !v6 )
      break;
    if ( !--a2 )
    {
      *v3 = 0;
      *(_DWORD *)sub_140012138() = 34;
      invalid_parameter_noinfo();
      return 34i64;
    }
  }
  return 0i64;
}


// --- Function: sub_14001F4F0 ---
__int64 __fastcall sub_14001F4F0(int a1, int a2, int a3, int a4, __int64 a5, __int64 a6)
{
  return sub_14001F520(a1, a2, a3, a4, a5, a6, 0);
}


// --- Function: sub_14001F520 ---
__int64 __fastcall sub_14001F520(ULONG_PTR a1, _QWORD *a2, char a3, int a4, _DWORD *a5, _DWORD *a6, int a7)
{
  DWORD v9; // esi
  char machine_sse_status; // al
  __int64 v11; // rax
  _DWORD *v12; // rdi
  ULONG_PTR v13; // rcx
  __int64 result; // rax
  ULONG_PTR Arguments; // [rsp+30h] [rbp+10h] BYREF

  Arguments = a1;
  v9 = -1073741811;
  *(_DWORD *)(a1 + 4) = 0;
  *(_DWORD *)(Arguments + 8) = 0;
  *(_DWORD *)(Arguments + 12) = 0;
  if ( (a3 & 0x10) != 0 )
  {
    v9 = -1073741681;
    *(_DWORD *)(Arguments + 4) |= 1u;
  }
  if ( (a3 & 2) != 0 )
  {
    v9 = -1073741677;
    *(_DWORD *)(Arguments + 4) |= 2u;
  }
  if ( (a3 & 1) != 0 )
  {
    v9 = -1073741679;
    *(_DWORD *)(Arguments + 4) |= 4u;
  }
  if ( (a3 & 4) != 0 )
  {
    v9 = -1073741682;
    *(_DWORD *)(Arguments + 4) |= 8u;
  }
  if ( (a3 & 8) != 0 )
  {
    v9 = -1073741680;
    *(_DWORD *)(Arguments + 4) |= 0x10u;
  }
  *(_DWORD *)(Arguments + 8) ^= (*(_DWORD *)(Arguments + 8) ^ ~(16 * (*a2 >> 7))) & 0x10;
  *(_DWORD *)(Arguments + 8) ^= (*(_DWORD *)(Arguments + 8) ^ ~(8 * (*a2 >> 9))) & 8;
  *(_DWORD *)(Arguments + 8) ^= (*(_DWORD *)(Arguments + 8) ^ ~(4 * (*a2 >> 10))) & 4;
  *(_DWORD *)(Arguments + 8) ^= (*(_DWORD *)(Arguments + 8) ^ ~(2 * (*a2 >> 11))) & 2;
  *(_DWORD *)(Arguments + 8) ^= (*(_DWORD *)(Arguments + 8) ^ ~(*(_DWORD *)a2 >> 12)) & 1;
  machine_sse_status = get_machine_sse_status();
  if ( (machine_sse_status & 1) != 0 )
    *(_DWORD *)(Arguments + 12) |= 0x10u;
  if ( (machine_sse_status & 4) != 0 )
    *(_DWORD *)(Arguments + 12) |= 8u;
  if ( (machine_sse_status & 8) != 0 )
    *(_DWORD *)(Arguments + 12) |= 4u;
  if ( (machine_sse_status & 0x10) != 0 )
    *(_DWORD *)(Arguments + 12) |= 2u;
  if ( (machine_sse_status & 0x20) != 0 )
    *(_DWORD *)(Arguments + 12) |= 1u;
  v11 = *(_DWORD *)a2 & 0x6000;
  if ( (*(_DWORD *)a2 & 0x6000) != 0 )
  {
    switch ( v11 )
    {
      case 8192i64:
        *(_DWORD *)Arguments &= ~2u;
        *(_DWORD *)Arguments |= 1u;
        break;
      case 16384i64:
        *(_DWORD *)Arguments &= ~1u;
        *(_DWORD *)Arguments |= 2u;
        break;
      case 24576i64:
        *(_DWORD *)Arguments |= 3u;
        break;
    }
  }
  else
  {
    *(_DWORD *)Arguments &= 0xFFFFFFFC;
  }
  *(_DWORD *)Arguments ^= (*(_DWORD *)Arguments ^ (32 * a4)) & 0x1FFE0;
  v12 = a6;
  *(_DWORD *)(Arguments + 32) |= 1u;
  if ( a7 )
  {
    *(_DWORD *)(Arguments + 32) &= 0xFFFFFFE1;
    *(_DWORD *)(Arguments + 16) = *a5;
    *(_DWORD *)(Arguments + 96) |= 1u;
    *(_DWORD *)(Arguments + 96) &= 0xFFFFFFE1;
    *(_DWORD *)(Arguments + 80) = *v12;
  }
  else
  {
    *(_DWORD *)(Arguments + 32) = *(_DWORD *)(Arguments + 32) & 0xFFFFFFE1 | 2;
    *(_QWORD *)(Arguments + 16) = *(_QWORD *)a5;
    *(_DWORD *)(Arguments + 96) |= 1u;
    *(_DWORD *)(Arguments + 96) = *(_DWORD *)(Arguments + 96) & 0xFFFFFFE1 | 2;
    *(_QWORD *)(Arguments + 80) = *(_QWORD *)v12;
  }
  sub_14001F870();
  RaiseException(v9, 0, 1u, &Arguments);
  v13 = Arguments;
  if ( (*(_BYTE *)(Arguments + 8) & 0x10) != 0 )
    *a2 &= ~0x80ui64;
  if ( (*(_BYTE *)(v13 + 8) & 8) != 0 )
    *a2 &= ~0x200ui64;
  if ( (*(_BYTE *)(v13 + 8) & 4) != 0 )
    *a2 &= ~0x400ui64;
  if ( (*(_BYTE *)(v13 + 8) & 2) != 0 )
    *a2 &= ~0x800ui64;
  if ( (*(_BYTE *)(v13 + 8) & 1) != 0 )
    *a2 &= ~0x1000ui64;
  if ( (*(_DWORD *)v13 & 3) != 0 )
  {
    switch ( *(_DWORD *)v13 & 3 )
    {
      case 1:
        *a2 &= ~0x4000ui64;
        *a2 |= 0x2000ui64;
        break;
      case 2:
        *a2 &= ~0x2000ui64;
        *a2 |= 0x4000ui64;
        break;
      case 3:
        *a2 |= 0x6000ui64;
        break;
    }
  }
  else
  {
    *a2 &= 0xFFFFFFFFFFFF9FFFui64;
  }
  if ( a7 )
  {
    result = *(unsigned int *)(v13 + 80);
    *v12 = result;
  }
  else
  {
    result = *(_QWORD *)(v13 + 80);
    *(_QWORD *)v12 = result;
  }
  return result;
}


// --- Function: sub_14001F830 ---
void __fastcall sub_14001F830(int a1)
{
  int v1; // ecx
  int v2; // ecx

  v1 = a1 - 1;
  if ( v1 )
  {
    v2 = v1 - 1;
    if ( !v2 || v2 == 1 )
      *(_DWORD *)sub_140012138() = 34;
  }
  else
  {
    *(_DWORD *)sub_140012138() = 33;
  }
}


// --- Function: sub_14001F870 ---
__int64 sub_14001F870()
{
  int v0; // et0

  v0 = _mm_getcsr();
  _mm_setcsr(v0 & 0xFFFFFFC0);
  return v0 & 0x3F;
}


// --- Function: sub_14001F890 ---
__int64 __fastcall sub_14001F890(int a1, int a2)
{
  unsigned int v2; // er8
  unsigned int v3; // eax

  v2 = _mm_getcsr();
  v3 = a2 & a1 | v2 & (~(_WORD)a2 | 0xFFFF807F);
  if ( byte_14003F580 && (v3 & 0x40) != 0 )
  {
    _mm_setcsr(v3);
    return v2;
  }
  else
  {
    _mm_setcsr(v3 & 0xFFFFFFBF);
    return v2;
  }
}


// --- Function: sub_14001F930 ---
__int64 __fastcall sub_14001F930(char a1)
{
  int v1; // et0
  int v2; // ecx
  __int64 result; // rax

  if ( (a1 & 0x3F) != 0 )
  {
    v1 = _mm_getcsr();
    v2 = a1 & 0x3F;
    result = v2 | (unsigned int)v1;
    _mm_setcsr(v2 | v1);
  }
  return result;
}


// --- Function: sub_14001F9F4 ---
__int64 __fastcall sub_14001F9F4(__int64 a1, unsigned int *a2, __int64 a3, unsigned int *a4)
{
  __int64 v5; // rbx

  _vcrt_lock(*a2);
  v5 = __ROR8__(_security_cookie ^ qword_140041D20, _security_cookie & 0x3F);
  _vcrt_unlock(*a4);
  return v5;
}


// --- Function: sub_14001FA8C ---
__int64 __fastcall sub_14001FA8C(unsigned int a1)
{
  struct __acrt_ptd *v2; // r15
  char v3; // r14
  __int64 v4; // rdx
  unsigned int v5; // ecx
  unsigned int v6; // ecx
  unsigned int v7; // ecx
  unsigned int v8; // ecx
  __int64 *v9; // rdi
  struct __acrt_ptd *v10; // rax
  __int64 v12; // rax
  __int64 v13; // rcx
  __int64 v14; // r13
  __int64 v15; // rsi
  int v16; // er12
  __int64 v17; // rax
  __int64 v18; // rcx
  __int64 v19; // rax
  int v20; // [rsp+78h] [rbp+10h]

  v2 = 0i64;
  v20 = 0;
  v3 = 1;
  v4 = a1 - 2;
  if ( a1 != 2 )
  {
    if ( a1 == 4 )
      goto LABEL_15;
    v4 = a1 - 6;
    if ( a1 == 6 )
      goto LABEL_9;
    if ( a1 == 8 || a1 == 11 )
    {
LABEL_15:
      v10 = sub_14001A054();
      v2 = v10;
      if ( !v10 )
        return 0xFFFFFFFFi64;
      v12 = *(_QWORD *)v10;
      v13 = v12 + 192;
      while ( v12 != v13 )
      {
        if ( *(_DWORD *)(v12 + 4) == a1 )
          goto LABEL_22;
        v12 += 16i64;
      }
      v12 = 0i64;
LABEL_22:
      if ( v12 )
      {
        v9 = (__int64 *)(v12 + 8);
        v3 = 0;
        goto LABEL_29;
      }
    }
    else
    {
      v4 = a1 - 15;
      if ( a1 == 15 )
        goto LABEL_9;
      v4 = a1 - 21;
      if ( a1 == 21 || a1 == 22 )
        goto LABEL_9;
    }
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 0xFFFFFFFFi64;
  }
LABEL_9:
  v5 = a1 - 2;
  if ( v5 )
  {
    v6 = v5 - 4;
    if ( !v6 )
    {
LABEL_25:
      v9 = &qword_140041D20;
      goto LABEL_29;
    }
    v7 = v6 - 9;
    if ( v7 )
    {
      v8 = v7 - 6;
      if ( v8 )
      {
        if ( v8 != 1 )
        {
          v9 = 0i64;
          goto LABEL_29;
        }
        goto LABEL_25;
      }
      v9 = &qword_140041D18;
    }
    else
    {
      v9 = &qword_140041D28;
    }
  }
  else
  {
    v9 = &qword_140041D10;
  }
LABEL_29:
  v14 = 0i64;
  if ( v3 )
    _vcrt_lock(3i64);
  v15 = *v9;
  if ( v3 )
    v15 = __ROR8__(_security_cookie ^ v15, _security_cookie & 0x3F);
  if ( v15 == 1 )
  {
    v16 = 2320;
    goto LABEL_45;
  }
  if ( !v15 )
  {
    if ( v3 )
      _vcrt_unlock(3i64);
    exit(3);
  }
  v16 = 2320;
  if ( a1 > 0xB || !_bittest(&v16, a1) )
    goto LABEL_39;
  v14 = *((_QWORD *)v2 + 1);
  *((_QWORD *)v2 + 1) = 0i64;
  if ( a1 == 8 )
  {
    v20 = *(_DWORD *)(sub_140019FF4() + 16);
    *(_DWORD *)(sub_140019FF4() + 16) = 140;
LABEL_39:
    if ( a1 == 8 )
    {
      v17 = *(_QWORD *)v2 + 48i64;
      v18 = *(_QWORD *)v2 + 192i64;
      while ( v17 != v18 )
      {
        *(_QWORD *)(v17 + 8) = 0i64;
        v17 += 16i64;
      }
      goto LABEL_45;
    }
  }
  *v9 = _security_cookie;
LABEL_45:
  if ( v3 )
    _vcrt_unlock(3i64);
  if ( v15 != 1 )
  {
    if ( a1 == 8 )
    {
      v19 = sub_140019FF4();
      ((void (__fastcall *)(__int64, _QWORD))v15)(8i64, *(unsigned int *)(v19 + 16));
    }
    else
    {
      ((void (__fastcall *)(_QWORD, __int64))v15)(a1, v4);
    }
    if ( a1 <= 0xB && _bittest(&v16, a1) )
    {
      *((_QWORD *)v2 + 1) = v14;
      if ( a1 == 8 )
        *(_DWORD *)(sub_140019FF4() + 16) = v20;
    }
  }
  return 0i64;
}


// --- Function: sub_14001FCE8 ---
int __fastcall sub_14001FCE8(UINT a1, char a2, const CHAR *a3, int a4, WCHAR *a5, int a6)
{
  bool v6; // zf

  if ( a1 > 0xDEAC )
  {
    if ( a1 == 57005
      || a1 == 57006
      || a1 == 57007
      || a1 == 57008
      || a1 == 57009
      || a1 == 57010
      || a1 == 57011
      || a1 == 65000 )
    {
      goto LABEL_15;
    }
    if ( a1 != 65001 )
      return MultiByteToWideChar(a1, a2, a3, a4, a5, a6);
    goto LABEL_26;
  }
  if ( a1 == 57004 )
    goto LABEL_15;
  if ( a1 > 0xC433 )
  {
    if ( a1 == 50229 )
      goto LABEL_15;
    if ( a1 != 54936 )
    {
      if ( a1 != 57002 )
      {
        v6 = a1 == 57003;
        goto LABEL_14;
      }
LABEL_15:
      a2 = 0;
      return MultiByteToWideChar(a1, a2, a3, a4, a5, a6);
    }
LABEL_26:
    a2 &= 8u;
    return MultiByteToWideChar(a1, a2, a3, a4, a5, a6);
  }
  if ( a1 == 50227 || a1 == 42 || a1 == 50220 || a1 == 50221 || a1 == 50222 )
    goto LABEL_15;
  v6 = a1 == 50225;
LABEL_14:
  if ( v6 )
    goto LABEL_15;
  return MultiByteToWideChar(a1, a2, a3, a4, a5, a6);
}


// --- Function: sub_14001FD78 ---
int __fastcall sub_14001FD78(UINT a1, int a2, const WCHAR *a3, int a4, CHAR *a5, int a6, const CHAR *a7, BOOL *a8)
{
  bool v10; // zf
  bool v11; // zf
  UINT v12; // eax
  unsigned int v13; // edx
  BOOL *v15; // r8

  if ( a1 > 0xDEAC )
  {
    if ( a1 == 57005 || a1 == 57006 || a1 == 57007 || a1 == 57008 || a1 == 57009 || a1 == 57010 || a1 == 57011 )
      goto LABEL_25;
    v12 = a1 - 65000;
    v11 = a1 == 65000;
LABEL_21:
    if ( v11 )
      goto LABEL_25;
    v10 = v12 == 1;
    goto LABEL_23;
  }
  if ( a1 == 57004 )
    goto LABEL_25;
  if ( a1 > 0xC433 )
  {
    if ( a1 == 50229 || a1 == 54936 )
      goto LABEL_25;
    v12 = a1 - 57002;
    v11 = a1 == 57002;
    goto LABEL_21;
  }
  if ( a1 == 50227 || a1 == 42 || a1 == 50220 || a1 == 50221 || a1 == 50222 )
    goto LABEL_25;
  v10 = a1 == 50225;
LABEL_23:
  if ( !v10 )
  {
    v13 = a2 & 0xFFFFFF7F;
    goto LABEL_26;
  }
LABEL_25:
  v13 = 0;
LABEL_26:
  v15 = a8;
  if ( a1 - 65000 <= 1 )
    v15 = 0i64;
  if ( a1 - 65000 <= 1 )
  {
    a7 = 0i64;
    if ( a8 )
      *a8 = 0;
  }
  return WideCharToMultiByte(a1, v13, a3, a4, a5, a6, a7, v15);
}


// --- Function: sub_14001FE60 ---
__int64 __fastcall sub_14001FE60(__int64 a1, __int64 a2)
{
  if ( !a1 || !a2 )
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
  }
  return 0x7FFFFFFFi64;
}


// --- Function: sub_14001FE90 ---
__int64 __fastcall sub_14001FE90(unsigned __int16 *a1, unsigned __int16 *a2)
{
  int v3; // er8
  int v4; // er9
  int v5; // ecx
  int v6; // ecx
  __int64 result; // rax

  do
  {
    v3 = *a1++;
    v4 = *a2++;
    if ( v3 != v4 )
    {
      v5 = v3 + 32;
      if ( (unsigned int)(v3 - 65) > 0x19 )
        v5 = v3;
      v3 = v5;
      v6 = v4 + 32;
      if ( (unsigned int)(v4 - 65) > 0x19 )
        v6 = v4;
      v4 = v6;
    }
    result = (unsigned int)(v3 - v4);
  }
  while ( v3 == v4 && v3 );
  return result;
}


// --- Function: sub_14001FEF0 ---
__int64 __fastcall sub_14001FEF0(__int64 a1, __int64 a2)
{
  if ( dword_1400417F8 )
    return sub_14001FF20(a1, a2, 0i64);
  if ( a1 && a2 )
    return sub_14001FE90((unsigned __int16 *)a1, (unsigned __int16 *)a2);
  return sub_14001FE60(a1, a2);
}


// --- Function: sub_14001FF20 ---
__int64 __fastcall sub_14001FF20(unsigned __int16 *a1, unsigned __int16 *a2, __int128 *a3)
{
  unsigned __int16 *v3; // rsi
  unsigned __int16 *v4; // rbp
  int v6; // eax
  __int64 v7; // rdx
  unsigned int v8; // ecx
  int v9; // ebx
  int v10; // edi
  unsigned __int8 v11; // cl
  unsigned __int16 v12; // ax
  unsigned __int8 v13; // cl
  unsigned __int16 v14; // ax
  __int64 v15; // [rsp+20h] [rbp-38h]
  __int128 v16; // [rsp+28h] [rbp-30h] BYREF
  char v17; // [rsp+38h] [rbp-20h]

  v3 = a2;
  v4 = a1;
  if ( a1 && a2 )
  {
    v17 = 0;
    if ( a3 )
    {
      v16 = *a3;
    }
    else if ( dword_1400417F8 )
    {
      v15 = sub_140019FF4();
      *(_QWORD *)&v16 = *(_QWORD *)(v15 + 144);
      *((_QWORD *)&v16 + 1) = *(_QWORD *)(v15 + 136);
      sub_14001A210(v15, (__int64 *)&v16);
      sub_14001A27C(v15, (__int64 *)&v16 + 1);
      v6 = *(_DWORD *)(v15 + 936);
      if ( (v6 & 2) == 0 )
      {
        *(_DWORD *)(v15 + 936) = v6 | 2;
        v17 = 1;
      }
    }
    else
    {
      v16 = *(_OWORD *)&off_14003F458;
    }
    v7 = v16;
    if ( *(_QWORD *)(v16 + 312) )
    {
      do
      {
        v9 = *v4++;
        v10 = *v3++;
        if ( v9 != v10 )
        {
          if ( (unsigned __int16)v9 >= 0x100u )
          {
            v12 = sub_1400269D4((unsigned __int16)v9, &v16);
            v7 = v16;
          }
          else
          {
            v11 = v9;
            if ( (*((_BYTE *)&unk_140031620 + 2 * (unsigned __int8)v9 + 2) & 1) != 0 )
              v11 = *(_BYTE *)((unsigned __int8)v9 + *(_QWORD *)(v7 + 272));
            v12 = v11;
          }
          v9 = v12;
          if ( v12 != v10 )
          {
            if ( (unsigned __int16)v10 >= 0x100u )
            {
              v14 = sub_1400269D4((unsigned __int16)v10, &v16);
              v7 = v16;
            }
            else
            {
              v13 = v10;
              if ( (*((_BYTE *)&unk_140031620 + 2 * (unsigned __int8)v10 + 2) & 1) != 0 )
                v13 = *(_BYTE *)((unsigned __int8)v10 + *(_QWORD *)(v7 + 272));
              v14 = v13;
            }
            v10 = v14;
          }
        }
        v8 = v9 - v10;
      }
      while ( v9 == v10 && v9 );
    }
    else
    {
      v8 = sub_14001FE90(v4, v3);
    }
    if ( v17 )
      *(_DWORD *)(v15 + 936) &= ~2u;
    return v8;
  }
  else
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 0x7FFFFFFFi64;
  }
}


// --- Function: sub_140020134 ---
char sub_140020134()
{
  return BYTE1(NtCurrentTeb()->ProcessEnvironmentBlock->NtGlobalFlag) & 1;
}


// --- Function: sub_140020150 ---
__int64 sub_140020150()
{
  return NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters->Flags >> 31;
}


// --- Function: sub_140020168 ---
__int64 sub_140020168()
{
  unsigned int v0; // ebx
  int v2; // [rsp+30h] [rbp+8h] BYREF

  v0 = 0;
  v2 = 0;
  if ( !(unsigned __int8)sub_140020150() )
    sub_140019044((__int64)&v2);
  LOBYTE(v0) = v2 != 1;
  return v0;
}


// --- Function: sub_1400201AC ---
__int64 __fastcall sub_1400201AC(const WCHAR *a1, __int64 a2, __int64 a3, UINT a4)
{
  void *v7; // rax
  unsigned int v8; // edx
  int v10; // eax
  size_t v11; // rsi
  unsigned int LastError; // eax
  unsigned __int64 v13; // rdx
  void *v14; // rax
  unsigned int v15; // er8
  int v16; // eax

  if ( !a1 )
  {
    if ( *(_BYTE *)(a2 + 40) )
    {
      sub_140018D90(*(LPVOID *)(a2 + 16));
      *(_BYTE *)(a2 + 40) = 0;
    }
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
LABEL_5:
    *(_QWORD *)(a2 + 32) = 0i64;
    return 0i64;
  }
  if ( !*a1 )
  {
    if ( !*(_QWORD *)(a2 + 24) )
    {
      if ( *(_BYTE *)(a2 + 40) )
      {
        sub_140018D90(*(LPVOID *)(a2 + 16));
        *(_BYTE *)(a2 + 40) = 0;
      }
      v7 = malloc_base(1ui64);
      *(_QWORD *)(a2 + 16) = v7;
      v8 = v7 == 0i64 ? 0xC : 0;
      if ( v7 )
        v8 = 0;
      *(_BYTE *)(a2 + 40) = v7 != 0i64;
      *(_QWORD *)(a2 + 24) = v7 != 0i64;
      if ( v8 )
        return v8;
    }
    **(_BYTE **)(a2 + 16) = 0;
    goto LABEL_5;
  }
  v10 = sub_14001FD78(a4, 0, a1, -1, 0i64, 0, 0i64, 0i64);
  v11 = v10;
  if ( !v10 )
    goto LABEL_16;
  v13 = *(_QWORD *)(a2 + 24);
  if ( v10 > v13 )
  {
    if ( *(_BYTE *)(a2 + 40) )
    {
      sub_140018D90(*(LPVOID *)(a2 + 16));
      *(_BYTE *)(a2 + 40) = 0;
    }
    v14 = malloc_base(v11);
    *(_QWORD *)(a2 + 16) = v14;
    v13 = v11 & -(__int64)(v14 != 0i64);
    v15 = v14 == 0i64 ? 0xC : 0;
    if ( v14 )
      v15 = 0;
    *(_BYTE *)(a2 + 40) = v14 != 0i64;
    *(_QWORD *)(a2 + 24) = v13;
    if ( v15 )
      return v15;
  }
  v16 = sub_14001FD78(a4, 0, a1, -1, *(CHAR **)(a2 + 16), v13, 0i64, 0i64);
  if ( !v16 )
  {
LABEL_16:
    LastError = GetLastError();
    sub_1400120C8(LastError);
    return *(unsigned int *)sub_140012138();
  }
  *(_QWORD *)(a2 + 32) = v16 - 1i64;
  return 0i64;
}


// --- Function: sub_140020358 ---
__int64 __fastcall sub_140020358(unsigned __int8 **a1, __int64 *a2)
{
  unsigned __int8 **v3; // rbx
  unsigned __int8 *v5; // rax
  __int64 v6; // rax
  unsigned __int8 *v7; // rcx
  unsigned int v8; // esi
  LPVOID *v9; // rdi
  LPVOID *j; // rbx
  LPVOID *v11; // rsi
  __int64 v12; // rdx
  _QWORD *v13; // rax
  signed __int64 v14; // r14
  __int64 v15; // rcx
  __int64 v16; // rax
  __int64 v17; // rbx
  LPVOID *k; // rbx
  LPVOID *i; // rbx
  __int64 v20; // rcx
  LPVOID *v21; // r14
  __int64 v22; // r12
  _BYTE *v23; // r8
  __int64 v24; // r15
  __int64 v25; // r15
  LPVOID *m; // rbx
  LPVOID lpMem[2]; // [rsp+30h] [rbp-20h] BYREF
  __int64 v28; // [rsp+40h] [rbp-10h]
  __int64 v29; // [rsp+98h] [rbp+48h] BYREF
  __int64 v30; // [rsp+A0h] [rbp+50h]
  __int64 v31; // [rsp+A8h] [rbp+58h]

  v3 = a1;
  if ( a2 )
  {
    *a2 = 0i64;
    v5 = *a1;
    *(_OWORD *)lpMem = 0i64;
    v28 = 0i64;
    while ( v5 )
    {
      strcpy((char *)&v29, "*?");
      v6 = sub_140026F10(v5, &v29);
      v7 = *v3;
      if ( v6 )
      {
        v8 = sub_140020718(v7);
        if ( v8 )
        {
          v9 = (LPVOID *)lpMem[0];
          for ( i = (LPVOID *)lpMem[0]; i != lpMem[1]; ++i )
            sub_140018D90(*i);
          goto LABEL_21;
        }
      }
      else
      {
        v8 = sub_140020594(v7, 0i64, 0i64, lpMem);
        if ( v8 )
        {
          v9 = (LPVOID *)lpMem[0];
          for ( j = (LPVOID *)lpMem[0]; j != lpMem[1]; ++j )
            sub_140018D90(*j);
          goto LABEL_21;
        }
      }
      v5 = *++v3;
    }
    v9 = (LPVOID *)lpMem[0];
    v11 = (LPVOID *)lpMem[1];
    v12 = 0i64;
    v30 = 0i64;
    v13 = lpMem[0];
    v14 = ((lpMem[1] - lpMem[0]) >> 3) + 1;
    if ( lpMem[0] != lpMem[1] )
    {
      do
      {
        v15 = -1i64;
        do
          ++v15;
        while ( *(_BYTE *)(*v13 + v15) );
        ++v13;
        v12 += v15 + 1;
      }
      while ( v13 != lpMem[1] );
      v30 = v12;
    }
    v16 = sub_1400165A4(((lpMem[1] - lpMem[0]) >> 3) + 1, v12, 1i64);
    v17 = v16;
    if ( !v16 )
    {
      sub_140018D90(0i64);
      for ( k = v9; k != v11; ++k )
        sub_140018D90(*k);
      v8 = -1;
LABEL_21:
      sub_140018D90(v9);
      return v8;
    }
    v20 = v16 + 8 * v14;
    v21 = v9;
    v31 = v20;
    v22 = v20;
    if ( v9 != v11 )
    {
      v29 = v16 - (_QWORD)v9;
      do
      {
        v23 = *v21;
        v24 = -1i64;
        do
          ++v24;
        while ( v23[v24] );
        v25 = v24 + 1;
        if ( (unsigned int)sub_1400265B0(v22, v30 + v20 - v22, v23, v25) )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v20 = v31;
        *(LPVOID *)((char *)v21 + v29) = (LPVOID)v22;
        v22 += v25;
        ++v21;
      }
      while ( v21 != v11 );
    }
    *a2 = v17;
    sub_140018D90(0i64);
    for ( m = v9; m != v11; ++m )
      sub_140018D90(*m);
    sub_140018D90(v9);
    return 0i64;
  }
  else
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 22i64;
  }
}


// --- Function: sub_140020594 ---
__int64 __fastcall sub_140020594(__int64 a1, __int64 a2, __int64 a3, void **a4)
{
  __int64 v4; // rbp
  unsigned int v6; // edi
  unsigned __int64 v10; // rbp
  size_t v12; // r15
  char *v13; // rax
  char *v14; // rbx
  char *v15; // r14
  char *v16; // rax
  unsigned __int64 v17; // r14
  char *v18; // rax

  v4 = -1i64;
  v6 = 0;
  do
    ++v4;
  while ( *(_BYTE *)(a1 + v4) );
  v10 = v4 + 1;
  if ( v10 > ~a3 )
    return 12i64;
  v12 = v10 + a3 + 1;
  v13 = (char *)calloc_base(v12, 1ui64);
  v14 = v13;
  if ( a3 && (unsigned int)sub_1400265B0(v13, v12, a2, a3) || (unsigned int)sub_1400265B0(&v14[a3], v12 - a3, a1, v10) )
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  v15 = (char *)a4[2];
  if ( a4[1] != v15 )
    goto LABEL_17;
  if ( *a4 )
  {
    v17 = (v15 - (_BYTE *)*a4) >> 3;
    if ( v17 <= 0x7FFFFFFFFFFFFFFFi64 )
    {
      v18 = (char *)recalloc_base(*a4, 2 * v17, 8ui64);
      if ( v18 )
      {
        *a4 = v18;
        a4[1] = &v18[8 * v17];
        a4[2] = &v18[16 * v17];
        sub_140018D90(0i64);
        goto LABEL_17;
      }
      sub_140018D90(0i64);
    }
  }
  else
  {
    *a4 = calloc_base(4ui64, 8ui64);
    sub_140018D90(0i64);
    v16 = (char *)*a4;
    if ( *a4 )
    {
      a4[1] = v16;
      a4[2] = v16 + 32;
LABEL_17:
      *(_QWORD *)a4[1] = v14;
      a4[1] = (char *)a4[1] + 8;
      goto LABEL_18;
    }
  }
  v6 = 12;
  sub_140018D90(v14);
LABEL_18:
  sub_140018D90(0i64);
  return v6;
}


// --- Function: sub_140020718 ---
__int64 __fastcall sub_140020718(unsigned __int8 *Start, unsigned __int8 *a2, __int64 a3)
{
  __int64 i; // rbx
  unsigned __int8 v6; // al
  unsigned __int8 v8; // r8
  char v9; // al
  __int64 v10; // r13
  unsigned int v11; // er9
  int v12; // eax
  const WCHAR *v13; // rcx
  HANDLE FirstFile; // rbx
  unsigned int v15; // ebx
  __int64 v16; // rsi
  UINT v17; // er9
  int v18; // eax
  void *v19; // r14
  _BYTE *v20; // rcx
  char v21; // al
  unsigned int v22; // er13
  __int64 v23; // rdx
  char v24[8]; // [rsp+30h] [rbp-D0h] BYREF
  __int64 v25; // [rsp+38h] [rbp-C8h]
  __int64 v26[2]; // [rsp+40h] [rbp-C0h] BYREF
  LPVOID lpMem; // [rsp+50h] [rbp-B0h]
  __int64 v28; // [rsp+58h] [rbp-A8h]
  __int64 v29; // [rsp+60h] [rbp-A0h]
  char v30; // [rsp+68h] [rbp-98h]
  __int64 v31[3]; // [rsp+70h] [rbp-90h] BYREF
  char v32; // [rsp+88h] [rbp-78h]
  __int64 v33[3]; // [rsp+90h] [rbp-70h] BYREF
  char v34; // [rsp+A8h] [rbp-58h]
  __int64 v35[2]; // [rsp+B0h] [rbp-50h] BYREF
  LPVOID v36; // [rsp+C0h] [rbp-40h]
  __int64 v37; // [rsp+C8h] [rbp-38h]
  __int64 v38; // [rsp+D0h] [rbp-30h]
  char v39; // [rsp+D8h] [rbp-28h]
  struct _WIN32_FIND_DATAW FindFileData; // [rsp+E0h] [rbp-20h] BYREF

  for ( i = 0x200000000801i64; a2 != Start; a2 = mbsdec(Start, a2) )
  {
    v6 = *a2 - 47;
    if ( v6 <= 0x2Du && _bittest64(&i, (char)v6) )
      break;
  }
  if ( *a2 == 58 && a2 != Start + 1 )
    return sub_140020594((__int64)Start, 0i64, 0i64, (void **)a3);
  v8 = *a2 - 47;
  if ( v8 > 0x2Du || (v9 = 1, !_bittest64(&i, (char)v8)) )
    v9 = 0;
  v10 = (a2 - Start + 1) & -(__int64)(v9 != 0);
  v25 = v10;
  sub_140029E10(&FindFileData, 0i64, 592i64);
  v26[0] = 0i64;
  v26[1] = 0i64;
  lpMem = 0i64;
  v28 = 0i64;
  v29 = 0i64;
  v30 = 0;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)v31, 0i64);
  if ( *(_DWORD *)(v31[1] + 12) == 65001 )
  {
    if ( v32 )
      *(_DWORD *)(v31[0] + 936) &= ~2u;
    v11 = 65001;
  }
  else if ( (unsigned int)sub_1400190A0() )
  {
    if ( v32 )
      *(_DWORD *)(v31[0] + 936) &= ~2u;
    v11 = 0;
  }
  else
  {
    if ( v32 )
      *(_DWORD *)(v31[0] + 936) &= ~2u;
    v11 = 1;
  }
  v12 = sub_140015808(Start, (__int64)v26, (__int64)v24, v11);
  v13 = (const WCHAR *)lpMem;
  if ( v12 )
    v13 = 0i64;
  FirstFile = FindFirstFileExW(v13, FindExInfoStandard, &FindFileData, FindExSearchNameMatch, 0i64, 0);
  if ( FirstFile == (HANDLE)-1i64 )
  {
    v15 = sub_140020594((__int64)Start, 0i64, 0i64, (void **)a3);
    if ( v30 )
      sub_140018D90(lpMem);
    return v15;
  }
  v16 = (__int64)(*(_QWORD *)(a3 + 8) - *(_QWORD *)a3) >> 3;
  while ( 1 )
  {
    v35[0] = 0i64;
    v35[1] = 0i64;
    v36 = 0i64;
    v37 = 0i64;
    v38 = 0i64;
    v39 = 0;
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)v33, 0i64);
    if ( *(_DWORD *)(v33[1] + 12) == 65001 )
    {
      if ( v34 )
        *(_DWORD *)(v33[0] + 936) &= ~2u;
      v17 = 65001;
    }
    else if ( (unsigned int)sub_1400190A0() )
    {
      if ( v34 )
        *(_DWORD *)(v33[0] + 936) &= ~2u;
      v17 = 0;
    }
    else
    {
      if ( v34 )
        *(_DWORD *)(v33[0] + 936) &= ~2u;
      v17 = 1;
    }
    v18 = sub_1400201AC(FindFileData.cFileName, (__int64)v35, (__int64)v24, v17);
    v19 = v36;
    v20 = v36;
    if ( v18 )
      v20 = 0i64;
    if ( *v20 == 46 )
    {
      v21 = v20[1];
      if ( !v21 || v21 == 46 && !v20[2] )
      {
        if ( v39 )
          sub_140018D90(v36);
        goto LABEL_52;
      }
    }
    v22 = sub_140020594((__int64)v20, (__int64)Start, v10, (void **)a3);
    if ( v22 )
      break;
    if ( v39 )
      sub_140018D90(v19);
    v10 = v25;
LABEL_52:
    if ( !FindNextFileW(FirstFile, &FindFileData) )
    {
      v23 = (__int64)(*(_QWORD *)(a3 + 8) - *(_QWORD *)a3) >> 3;
      if ( v16 != v23 )
        sub_140026AD0(*(_QWORD *)a3 + 8 * v16, v23 - v16, 8i64, unknown_libname_31);
      FindClose(FirstFile);
      if ( v30 )
        sub_140018D90(lpMem);
      return 0i64;
    }
  }
  if ( v39 )
    sub_140018D90(v19);
  FindClose(FirstFile);
  if ( v30 )
    sub_140018D90(lpMem);
  return v22;
}


// --- Function: sub_140020A78 ---
// attributes: thunk
__int64 __fastcall sub_140020A78(unsigned __int8 **a1, __int64 *a2)
{
  return sub_140020358(a1, a2);
}


// --- Function: sub_140020A80 ---
__int64 __fastcall sub_140020A80(HMODULE a1, __int64 a2, unsigned int a3)
{
  __int64 v3; // rdi
  unsigned int LastError; // eax
  int v7; // er9
  char v8[8]; // [rsp+20h] [rbp-E0h] BYREF
  __int64 v9[3]; // [rsp+28h] [rbp-D8h] BYREF
  char v10; // [rsp+40h] [rbp-C0h]
  __int64 v11[4]; // [rsp+48h] [rbp-B8h] BYREF
  __int64 v12; // [rsp+68h] [rbp-98h]
  char v13; // [rsp+70h] [rbp-90h]
  WCHAR Filename[264]; // [rsp+80h] [rbp-80h] BYREF

  v3 = a3;
  if ( GetModuleFileNameW(a1, Filename, 0x105u) )
  {
    v12 = 0i64;
    v11[0] = a2;
    v11[1] = v3;
    v11[3] = v3;
    v11[2] = a2;
    v13 = 0;
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)v9, 0i64);
    v7 = 65001;
    if ( *(_DWORD *)(v9[1] + 12) == 65001 )
    {
      if ( v10 )
        *(_DWORD *)(v9[0] + 936) &= ~2u;
    }
    else if ( (unsigned int)sub_1400190A0() )
    {
      if ( v10 )
        *(_DWORD *)(v9[0] + 936) &= ~2u;
      v7 = 0;
    }
    else
    {
      if ( v10 )
        *(_DWORD *)(v9[0] + 936) &= ~2u;
      v7 = 1;
    }
    sub_1400159A8(Filename, (__int64)v11, (__int64)v8, v7);
    return (unsigned int)v12;
  }
  else
  {
    LastError = GetLastError();
    sub_1400120C8(LastError);
    return 0i64;
  }
}


// --- Function: sub_140020BA4 ---
__int64 __fastcall sub_140020BA4(__int64 a1, unsigned int *a2, volatile signed __int32 ****a3, unsigned int *a4)
{
  _OWORD *v6; // rax
  _OWORD *v7; // rcx
  __int64 v8; // r8
  __int64 v9; // r9
  _OWORD *v10; // rax
  _OWORD *v11; // rcx
  LPVOID *v12; // rcx

  _vcrt_lock(*a2);
  v6 = (**a3)[17] + 6;
  v7 = (_OWORD *)qword_140041E10;
  if ( !qword_140041E10 )
    goto LABEL_7;
  if ( (**a3)[17] == (volatile signed __int32 *)-24i64 )
  {
    sub_140029E10(qword_140041E10, 0i64, 257i64);
LABEL_7:
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    v8 = 2i64;
    goto LABEL_8;
  }
  v8 = 2i64;
  v9 = 2i64;
  do
  {
    *v7 = *v6;
    v7[1] = v6[1];
    v7[2] = v6[2];
    v7[3] = v6[3];
    v7[4] = v6[4];
    v7[5] = v6[5];
    v7[6] = v6[6];
    v7 += 8;
    *(v7 - 1) = v6[7];
    v6 += 8;
    --v9;
  }
  while ( v9 );
  *(_BYTE *)v7 = *(_BYTE *)v6;
LABEL_8:
  v10 = (_OWORD *)((char *)(**a3)[17] + 281);
  v11 = (_OWORD *)qword_140041E18;
  if ( !qword_140041E18 )
  {
LABEL_13:
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    goto LABEL_14;
  }
  if ( (**a3)[17] == (volatile signed __int32 *)-281i64 )
  {
    sub_140029E10(qword_140041E18, 0i64, 256i64);
    goto LABEL_13;
  }
  do
  {
    *v11 = *v10;
    v11[1] = v10[1];
    v11[2] = v10[2];
    v11[3] = v10[3];
    v11[4] = v10[4];
    v11[5] = v10[5];
    v11[6] = v10[6];
    v11 += 8;
    *(v11 - 1) = v10[7];
    v10 += 8;
    --v8;
  }
  while ( v8 );
LABEL_14:
  if ( _InterlockedExchangeAdd(**a3[1], 0xFFFFFFFF) == 1 )
  {
    v12 = (LPVOID *)*a3[1];
    if ( *v12 != &unk_14003F730 )
      sub_140018D90(*v12);
  }
  **a3[1] = (**a3)[17];
  _InterlockedIncrement((**a3)[17]);
  return _vcrt_unlock(*a4);
}


// --- Function: sub_140020DF4 ---
char __fastcall sub_140020DF4(__int64 a1)
{
  __int64 v2; // rdx
  _WORD *v3; // rdi
  __int64 i; // rcx
  __int64 j; // rdi
  char *v6; // rcx
  __int64 v7; // rbx
  char *v8; // rcx
  char result; // al

  sub_140029E10(a1 + 24, 0i64, 257i64);
  v2 = 0i64;
  v3 = (_WORD *)(a1 + 12);
  *(_QWORD *)(a1 + 4) = 0i64;
  *(_QWORD *)(a1 + 544) = 0i64;
  for ( i = 6i64; i; --i )
    *v3++ = 0;
  for ( j = 0i64; j < 257; ++j )
  {
    v6 = (char *)&unk_14003F730 + j;
    v6[a1 - (_QWORD)&unk_14003F748 + 48] = v6[24];
  }
  v7 = a1 - (_QWORD)&unk_14003F849;
  do
  {
    v8 = (char *)&unk_14003F730 + v2++;
    result = v8[281];
    v8[v7 + 562] = result;
  }
  while ( v2 < 256 );
  return result;
}


// --- Function: sub_140021084 ---
__int64 sub_140021084(int a1, char a2, ...)
{
  unsigned int SystemCP; // edi
  _DWORD *v6; // rbx
  char *v7; // rcx
  __int64 v8; // rdx
  __int64 v9; // r8
  _OWORD *v10; // rax
  __int128 v11; // xmm1
  __int128 v12; // xmm0
  __int128 v13; // xmm1
  __int128 v14; // xmm0
  __int128 v15; // xmm1
  __int128 v16; // xmm0
  __int128 v17; // xmm1
  __int128 v18; // xmm0
  __int128 v19; // xmm1
  __int64 v20; // rax
  _OWORD *v21; // rcx
  char *v22; // rax
  __int128 v23; // xmm1
  __int128 v24; // xmm0
  __int128 v25; // xmm1
  __int128 v26; // xmm0
  __int128 v27; // xmm1
  __int128 v28; // xmm0
  __int128 v29; // xmm1
  __int128 v30; // xmm0
  __int128 v31; // xmm1
  __int64 v32; // rax
  unsigned int v33; // esi
  void *v34; // rcx
  int v35; // [rsp+28h] [rbp-E0h] BYREF
  unsigned int v36; // [rsp+2Ch] [rbp-DCh] BYREF
  __int64 v37; // [rsp+30h] [rbp-D8h] BYREF
  volatile signed __int32 ***v38[2]; // [rsp+38h] [rbp-D0h] BYREF
  char v39[560]; // [rsp+48h] [rbp-C0h] BYREF
  struct __acrt_ptd *v40; // [rsp+2A8h] [rbp+1A0h] BYREF
  va_list va; // [rsp+2A8h] [rbp+1A0h]
  struct __crt_multibyte_data **v42; // [rsp+2B0h] [rbp+1A8h] BYREF
  va_list va1; // [rsp+2B0h] [rbp+1A8h]
  va_list va2; // [rsp+2B8h] [rbp+1B0h] BYREF

  va_start(va2, a2);
  va_start(va1, a2);
  va_start(va, a2);
  v40 = va_arg(va1, struct __acrt_ptd *);
  va_copy(va2, va1);
  v42 = va_arg(va2, struct __crt_multibyte_data **);
  update_thread_multibyte_data_internal(v40, v42);
  SystemCP = getSystemCP(a1);
  if ( SystemCP == *(_DWORD *)(*((_QWORD *)v40 + 17) + 4i64) )
    return 0i64;
  v6 = malloc_base(0x228ui64);
  if ( v6 )
  {
    v7 = v39;
    v8 = 4i64;
    v9 = 4i64;
    v10 = (_OWORD *)*((_QWORD *)v40 + 17);
    do
    {
      v11 = v10[1];
      *(_OWORD *)v7 = *v10;
      v12 = v10[2];
      *((_OWORD *)v7 + 1) = v11;
      v13 = v10[3];
      *((_OWORD *)v7 + 2) = v12;
      v14 = v10[4];
      *((_OWORD *)v7 + 3) = v13;
      v15 = v10[5];
      *((_OWORD *)v7 + 4) = v14;
      v16 = v10[6];
      *((_OWORD *)v7 + 5) = v15;
      v17 = v10[7];
      v10 += 8;
      *((_OWORD *)v7 + 6) = v16;
      v7 += 128;
      *((_OWORD *)v7 - 1) = v17;
      --v9;
    }
    while ( v9 );
    v18 = *v10;
    v19 = v10[1];
    v20 = *((_QWORD *)v10 + 4);
    *(_OWORD *)v7 = v18;
    *((_OWORD *)v7 + 1) = v19;
    *((_QWORD *)v7 + 4) = v20;
    v21 = v6;
    v22 = v39;
    do
    {
      v23 = *((_OWORD *)v22 + 1);
      *v21 = *(_OWORD *)v22;
      v24 = *((_OWORD *)v22 + 2);
      v21[1] = v23;
      v25 = *((_OWORD *)v22 + 3);
      v21[2] = v24;
      v26 = *((_OWORD *)v22 + 4);
      v21[3] = v25;
      v27 = *((_OWORD *)v22 + 5);
      v21[4] = v26;
      v28 = *((_OWORD *)v22 + 6);
      v21[5] = v27;
      v29 = *((_OWORD *)v22 + 7);
      v22 += 128;
      v21[6] = v28;
      v21 += 8;
      *(v21 - 1) = v29;
      --v8;
    }
    while ( v8 );
    v30 = *(_OWORD *)v22;
    v31 = *((_OWORD *)v22 + 1);
    v32 = *((_QWORD *)v22 + 4);
    *v21 = v30;
    v21[1] = v31;
    *((_QWORD *)v21 + 4) = v32;
    *v6 = 0;
    v33 = sub_140021428(SystemCP, v6, 0i64, 128i64);
    if ( v33 == -1 )
    {
      *(_DWORD *)sub_140012138() = 22;
      sub_140018D90(v6);
      return 0xFFFFFFFFi64;
    }
    else
    {
      if ( !a2 )
        _acrt_set_locale_changed();
      if ( _InterlockedExchangeAdd(*((volatile signed __int32 **)v40 + 17), 0xFFFFFFFF) == 1 )
      {
        v34 = (void *)*((_QWORD *)v40 + 17);
        if ( v34 != &unk_14003F730 )
          sub_140018D90(v34);
      }
      *v6 = 1;
      *((_QWORD *)v40 + 17) = v6;
      if ( (*((_DWORD *)v40 + 234) & dword_14003F470) == 0 )
      {
        va_copy((va_list)v38, va);
        va_copy((va_list)&v38[1], va1);
        v36 = 5;
        LODWORD(v37) = 5;
        sub_140020BA4((__int64)&v35, (unsigned int *)&v37, v38, &v36);
        if ( a2 )
          off_14003F460 = *v42;
      }
      sub_140018D90(0i64);
      return v33;
    }
  }
  else
  {
    sub_140018D90(0i64);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_14002140C ---
struct __crt_multibyte_data *sub_14002140C()
{
  struct __acrt_ptd *v0; // rax

  v0 = (struct __acrt_ptd *)sub_140019FF4();
  return update_thread_multibyte_data_internal(v0, &qword_140041E20);
}


// --- Function: sub_140021428 ---
__int64 __fastcall sub_140021428(int a1, __int64 a2)
{
  const wchar_t *v3; // rbx
  UINT SystemCP; // edi
  unsigned int v5; // er14
  _DWORD *v6; // rax
  int v7; // ebp
  _WORD *v8; // rdi
  __int64 j; // rcx
  bool v10; // zf
  BYTE *i; // rcx
  unsigned int v12; // eax
  unsigned int v13; // edx
  __int64 v14; // rdi
  __int64 v15; // rdx
  _BYTE *v16; // rax
  __int64 v17; // rcx
  const wchar_t *v18; // rax
  __int64 v20; // rax
  _BYTE *v21; // r15
  __int64 v22; // r14
  char *v23; // r9
  unsigned __int8 *v24; // rdx
  unsigned int v25; // er8
  __int64 v26; // r10
  UINT v27; // edi
  UINT v28; // edi
  UINT v29; // edi
  _WORD *v30; // rdx
  __int64 v31; // rcx
  struct _cpinfo CPInfo; // [rsp+20h] [rbp-48h] BYREF

  memset(&CPInfo, 0, sizeof(CPInfo));
  v3 = 0i64;
  SystemCP = getSystemCP(a1);
  if ( !SystemCP )
  {
LABEL_57:
    sub_140020DF4(a2);
    return 0i64;
  }
  v5 = 0;
  v6 = &unk_14003FB80;
  v7 = 1;
  do
  {
    if ( *v6 == SystemCP )
    {
      sub_140029E10(a2 + 24, 0i64, 257i64);
      v20 = v5;
      v21 = &unk_14003FB70;
      v22 = 4i64;
      v23 = (char *)&unk_14003FB80 + 48 * v20 + 16;
      do
      {
        v24 = (unsigned __int8 *)v23;
        if ( *v23 )
        {
          do
          {
            if ( !v24[1] )
              break;
            v25 = *v24;
            if ( v25 <= v24[1] )
            {
              v26 = v25 + 1;
              do
              {
                if ( (unsigned int)v26 >= 0x101 )
                  break;
                ++v25;
                *(_BYTE *)(v26 + a2 + 24) |= *v21;
                v26 = (unsigned int)(v26 + 1);
              }
              while ( v25 <= v24[1] );
            }
            v24 += 2;
          }
          while ( *v24 );
        }
        v23 += 8;
        ++v21;
        --v22;
      }
      while ( v22 );
      *(_DWORD *)(a2 + 4) = SystemCP;
      *(_DWORD *)(a2 + 8) = 1;
      v27 = SystemCP - 932;
      if ( v27 )
      {
        v28 = v27 - 4;
        if ( v28 )
        {
          v29 = v28 - 13;
          if ( v29 )
          {
            if ( v29 == 1 )
              v3 = L"zh-TW";
          }
          else
          {
            v3 = L"ko-KR";
          }
        }
        else
        {
          v3 = L"zh-CN";
        }
      }
      else
      {
        v3 = L"ja-JP";
      }
      *(_QWORD *)(a2 + 544) = v3;
      v30 = (_WORD *)(a2 + 12);
      v31 = 6i64;
      do
      {
        *v30 = *(_WORD *)((char *)v30 + (_QWORD)&unk_14003FB80 + 48 * v20 - a2 - 8);
        ++v30;
        --v31;
      }
      while ( v31 );
      goto LABEL_56;
    }
    ++v5;
    v6 += 12;
  }
  while ( v5 < 5 );
  if ( SystemCP == 65000 || !IsValidCodePage((unsigned __int16)SystemCP) )
    return 0xFFFFFFFFi64;
  if ( SystemCP == 65001 )
  {
    *(_QWORD *)(a2 + 4) = 65001i64;
    *(_QWORD *)(a2 + 544) = 0i64;
    *(_DWORD *)(a2 + 24) = 0;
    *(_WORD *)(a2 + 28) = 0;
    goto LABEL_9;
  }
  if ( !GetCPInfo(SystemCP, &CPInfo) )
  {
    if ( dword_140041E28 )
      goto LABEL_57;
    return 0xFFFFFFFFi64;
  }
  sub_140029E10(a2 + 24, 0i64, 257i64);
  v10 = CPInfo.MaxCharSize == 2;
  *(_DWORD *)(a2 + 4) = SystemCP;
  *(_QWORD *)(a2 + 544) = 0i64;
  if ( v10 )
  {
    for ( i = CPInfo.LeadByte; *i; i += 2 )
    {
      if ( !i[1] )
        break;
      v12 = i[1];
      v13 = *i;
      if ( v13 <= v12 )
      {
        v14 = v13 + 1;
        v15 = v12 - v13 + 1;
        do
        {
          *(_BYTE *)(v14 + a2 + 24) |= 4u;
          v14 = (unsigned int)(v14 + 1);
          --v15;
        }
        while ( v15 );
      }
    }
    v16 = (_BYTE *)(a2 + 26);
    v17 = 254i64;
    do
    {
      *v16++ |= 8u;
      --v17;
    }
    while ( v17 );
    switch ( *(_DWORD *)(a2 + 4) )
    {
      case 0x3A4:
        v18 = L"ja-JP";
        break;
      case 0x3A8:
        v18 = L"zh-CN";
        break;
      case 0x3B5:
        v18 = L"ko-KR";
        break;
      case 0x3B6:
        v18 = L"zh-TW";
        break;
      default:
        v18 = 0i64;
        break;
    }
    *(_QWORD *)(a2 + 544) = v18;
  }
  else
  {
    v7 = 0;
  }
  *(_DWORD *)(a2 + 8) = v7;
LABEL_9:
  v8 = (_WORD *)(a2 + 12);
  for ( j = 6i64; j; --j )
    *v8++ = 0;
LABEL_56:
  setSBUpLow((struct __crt_multibyte_data *)a2);
  return 0i64;
}


// --- Function: sub_140021778 ---
CHAR *sub_140021778()
{
  LPWCH EnvironmentStringsW; // rax
  CHAR *v1; // rsi
  WCHAR *v2; // rbx
  char *v4; // rbp
  __int64 v5; // rax
  __int64 v6; // rbp
  int v7; // er14
  CHAR *v8; // rax
  CHAR *v9; // rdi

  EnvironmentStringsW = GetEnvironmentStringsW();
  v1 = 0i64;
  v2 = EnvironmentStringsW;
  if ( !EnvironmentStringsW )
    return 0i64;
  v4 = (char *)EnvironmentStringsW;
  if ( *EnvironmentStringsW )
  {
    do
    {
      v5 = -1i64;
      do
        ++v5;
      while ( *(_WORD *)&v4[2 * v5] );
      v4 += 2 * v5 + 2;
    }
    while ( *(_WORD *)v4 );
  }
  v6 = (v4 - (char *)v2 + 2) >> 1;
  v7 = sub_14001FD78(0, 0, v2, v6, 0i64, 0, 0i64, 0i64);
  if ( !v7 )
  {
LABEL_8:
    FreeEnvironmentStringsW(v2);
    return 0i64;
  }
  v8 = (CHAR *)malloc_base(v7);
  v9 = v8;
  if ( !v8 )
  {
    sub_140018D90(0i64);
    goto LABEL_8;
  }
  if ( sub_14001FD78(0, 0, v2, v6, v8, v7, 0i64, 0i64) )
  {
    sub_140018D90(0i64);
    v1 = v9;
  }
  else
  {
    sub_140018D90(v9);
  }
  FreeEnvironmentStringsW(v2);
  return v1;
}


// --- Function: sub_140021888 ---
__int64 __fastcall sub_140021888(LPVOID lpMem, int a2)
{
  unsigned int v2; // esi
  void *v5; // rdi
  _BYTE *v6; // rax
  _BYTE *v7; // r13
  __int64 *v8; // r14
  char v9; // bp
  unsigned int v10; // ebp
  __int64 v12; // rax
  __int64 v13; // r12
  __int64 *i; // rbx
  __int64 v15; // rbx
  void *v16; // rbx
  unsigned __int64 v17; // rbx
  size_t v18; // rdx
  _QWORD *v19; // r14
  __int64 v20; // r14
  _BYTE *v21; // rax
  _BYTE *v22; // rbx

  v2 = 0;
  if ( lpMem )
  {
    v5 = lpMem;
    v6 = (_BYTE *)sub_1400295DC(lpMem, 61i64);
    v7 = v6;
    if ( !v6 || v6 == lpMem )
    {
      *(_DWORD *)sub_140012138() = 22;
      sub_140018D90(lpMem);
      return -1i64;
    }
    v8 = (__int64 *)Block;
    v9 = v6[1];
    if ( Block == (void *)qword_140041780 )
    {
      v8 = (__int64 *)sub_140021BE0(Block);
      Block = v8;
    }
    if ( !v8 )
    {
      if ( a2 && qword_140041770 )
      {
        if ( !unknown_libname_29() )
        {
          *(_DWORD *)sub_140012138() = 22;
LABEL_12:
          v10 = -1;
LABEL_13:
          sub_140018D90(lpMem);
          return v10;
        }
        v8 = (__int64 *)Block;
        if ( Block == (void *)qword_140041780 )
        {
          v8 = (__int64 *)sub_140021BE0(Block);
          Block = v8;
        }
      }
      else
      {
        if ( !v9 )
          goto LABEL_39;
        Block = calloc_base(1ui64, 8ui64);
        sub_140018D90(0i64);
        v8 = (__int64 *)Block;
        if ( !Block )
          goto LABEL_12;
        if ( !qword_140041770 )
        {
          qword_140041770 = (__int64)calloc_base(1ui64, 8ui64);
          sub_140018D90(0i64);
          if ( !qword_140041770 )
            goto LABEL_12;
          v8 = (__int64 *)Block;
        }
      }
      if ( !v8 )
        goto LABEL_12;
    }
    v12 = *v8;
    v13 = v7 - (_BYTE *)lpMem;
    for ( i = v8; ; v12 = *i )
    {
      if ( !v12 )
      {
        v15 = -(i - v8);
        goto LABEL_29;
      }
      if ( !(unsigned int)sub_140027380(lpMem, v12, v7 - (_BYTE *)lpMem)
        && (*(_BYTE *)(v13 + *i) == 61 || !*(_BYTE *)(v13 + *i)) )
      {
        break;
      }
      ++i;
    }
    v15 = i - v8;
LABEL_29:
    if ( v15 >= 0 && *v8 )
    {
      sub_140018D90((LPVOID)v8[v15]);
      if ( !v9 )
      {
        while ( v8[v15] )
        {
          v8[v15] = v8[v15 + 1];
          ++v15;
        }
        v16 = recalloc_base(v8, v15, 8ui64);
        sub_140018D90(0i64);
        if ( v16 )
          Block = v16;
LABEL_45:
        if ( a2 )
        {
          v20 = -1i64;
          do
            ++v20;
          while ( *((_BYTE *)lpMem + v20) );
          v21 = calloc_base(v20 + 2, 1ui64);
          v22 = v21;
          if ( !v21 )
          {
            sub_140018D90(0i64);
LABEL_53:
            sub_140018D90(v5);
            return v2;
          }
          if ( (unsigned int)sub_140018BA0(v21, v20 + 2, (__int64)lpMem) )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          v7[v22 - (_BYTE *)lpMem] = 0;
          if ( !(unsigned int)sub_140027524(v22, (unsigned __int64)&v7[v22 - (_BYTE *)lpMem + 1] & -(__int64)(v9 != 0)) )
          {
            *(_DWORD *)sub_140012138() = 42;
            sub_140018D90(v22);
            v2 = -1;
            goto LABEL_53;
          }
          sub_140018D90(v22);
        }
        sub_140018D90(v5);
        return 0i64;
      }
      v8[v15] = (__int64)lpMem;
LABEL_44:
      v5 = 0i64;
      goto LABEL_45;
    }
    if ( v9 )
    {
      v17 = -v15;
      v18 = v17 + 2;
      if ( v17 + 2 < v17 )
        goto LABEL_12;
      if ( v18 >= 0x1FFFFFFFFFFFFFFFi64 )
        goto LABEL_12;
      v19 = recalloc_base(v8, v18, 8ui64);
      sub_140018D90(0i64);
      if ( !v19 )
        goto LABEL_12;
      v19[v17] = lpMem;
      v19[v17 + 1] = 0i64;
      Block = v19;
      goto LABEL_44;
    }
LABEL_39:
    v10 = 0;
    goto LABEL_13;
  }
  *(_DWORD *)sub_140012138() = 22;
  return -1i64;
}


// --- Function: sub_140021BE0 ---
_BYTE *__fastcall sub_140021BE0(__int64 *a1)
{
  __int64 *v1; // rdi
  __int64 v3; // rcx
  __int64 *i; // rax
  _BYTE *v5; // rbx
  __int64 v6; // rax
  signed __int64 v7; // r14
  __int64 v8; // rsi
  _BYTE *v9; // rcx

  v1 = a1;
  if ( !a1 )
    return 0i64;
  v3 = 0i64;
  for ( i = v1; *i; ++i )
    ++v3;
  v5 = calloc_base(v3 + 1, 8ui64);
  if ( !v5 )
LABEL_15:
    abort();
  v6 = *v1;
  if ( *v1 )
  {
    v7 = v5 - (_BYTE *)v1;
    do
    {
      v8 = -1i64;
      do
        ++v8;
      while ( *(_BYTE *)(v6 + v8) );
      *(__int64 *)((char *)v1 + v7) = (__int64)calloc_base(v8 + 1, 1ui64);
      sub_140018D90(0i64);
      v9 = *(_BYTE **)((char *)v1 + v7);
      if ( !v9 )
        goto LABEL_15;
      if ( (unsigned int)sub_140018BA0(v9, v8 + 1, *v1) )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v6 = *++v1;
    }
    while ( *v1 );
  }
  sub_140018D90(0i64);
  return v5;
}


// --- Function: sub_140021CC8 ---
// attributes: thunk
__int64 __fastcall sub_140021CC8(LPVOID lpMem, int a2)
{
  return sub_140021888(lpMem, a2);
}


// --- Function: sub_140021DC0 ---
char sub_140021DC0()
{
  hHeap = 0i64;
  return 1;
}


// --- Function: sub_140021DE8 ---
char __fastcall sub_140021DE8(unsigned __int8 (**a1)(void), unsigned __int8 (**a2)(void))
{
  unsigned __int8 (**v4)(void); // rbx
  unsigned __int8 (**v5)(void); // rbx

  if ( a1 == a2 )
    return 1;
  v4 = a1;
  do
  {
    if ( *v4 && !(*v4)() )
      break;
    v4 += 2;
  }
  while ( v4 != a2 );
  if ( v4 == a2 )
    return 1;
  if ( v4 != a1 )
  {
    v5 = v4 - 1;
    do
    {
      if ( *(v5 - 1) )
      {
        if ( *v5 )
          ((void (__fastcall *)(_QWORD))*v5)(0i64);
      }
      v5 -= 2;
    }
    while ( v5 + 1 != a1 );
  }
  return 0;
}


// --- Function: sub_140021E68 ---
char __fastcall sub_140021E68(__int64 a1, __int64 a2)
{
  __int64 i; // rbx
  void (__fastcall *v4)(_QWORD); // rax

  for ( i = a2; i != a1; i -= 16i64 )
  {
    v4 = *(void (__fastcall **)(_QWORD))(i - 8);
    if ( v4 )
      v4(0i64);
  }
  return 1;
}


// --- Function: sub_140021EB0 ---
__int64 __fastcall sub_140021EB0(_WORD *a1, __int64 a2, __int64 a3)
{
  _WORD *v3; // r9
  __int64 v5; // r8
  __int16 v6; // ax

  v3 = a1;
  if ( !a1 || !a2 )
    goto LABEL_5;
  if ( !a3 )
  {
    *a1 = 0;
LABEL_5:
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 22i64;
  }
  while ( *a1 )
  {
    ++a1;
    if ( !--a2 )
    {
      *v3 = 0;
      goto LABEL_5;
    }
  }
  v5 = a3 - (_QWORD)a1;
  while ( 1 )
  {
    v6 = *(_WORD *)((char *)a1 + v5);
    *a1++ = v6;
    if ( !v6 )
      break;
    if ( !--a2 )
    {
      *v3 = 0;
      *(_DWORD *)sub_140012138() = 34;
      invalid_parameter_noinfo();
      return 34i64;
    }
  }
  return 0i64;
}


// --- Function: sub_140021F40 ---
__int64 __fastcall sub_140021F40(_WORD *a1, __int64 a2, __int64 a3, __int64 a4)
{
  __int64 v4; // rsi
  __int64 v5; // rdi
  _WORD *v6; // r11
  __int64 result; // rax
  __int64 v8; // r10
  __int16 v9; // ax
  __int16 v10; // ax
  __int64 v11; // rbx
  __int64 v12; // rax

  v4 = a4;
  v5 = a2;
  v6 = a1;
  if ( a4 )
  {
    if ( !a1 )
    {
LABEL_11:
      *(_DWORD *)sub_140012138() = 22;
      invalid_parameter_noinfo();
      return 22i64;
    }
  }
  else if ( !a1 )
  {
    if ( !a2 )
      return 0i64;
    goto LABEL_11;
  }
  if ( !a2 )
    goto LABEL_11;
  if ( !a4 )
  {
    *a1 = 0;
    return 0i64;
  }
  if ( !a3 )
  {
    *a1 = 0;
    goto LABEL_11;
  }
  v8 = a3 - (_QWORD)a1;
  if ( a4 == -1 )
  {
    while ( 1 )
    {
      v9 = *(_WORD *)((char *)a1 + v8);
      *a1++ = v9;
      if ( !v9 )
        break;
      if ( !--a2 )
        goto LABEL_23;
    }
  }
  else
  {
    while ( 1 )
    {
      v10 = *(_WORD *)((char *)a1 + v8);
      v11 = a4;
      *a1++ = v10;
      if ( !v10 )
        break;
      if ( --a2 )
      {
        if ( --a4 )
          continue;
      }
      v12 = v11 - 1;
      if ( !a2 )
        v12 = v11;
      if ( !v12 )
        *a1 = 0;
LABEL_23:
      if ( !a2 )
      {
        if ( v4 == -1 )
        {
          result = 80i64;
          v6[v5 - 1] = 0;
        }
        else
        {
          *v6 = 0;
          *(_DWORD *)sub_140012138() = 34;
          invalid_parameter_noinfo();
          return 34i64;
        }
        return result;
      }
      return 0i64;
    }
  }
  return 0i64;
}


// --- Function: sub_140022084 ---
char *sub_140022084()
{
  char *v0; // rax
  char *v1; // rsi
  char *v2; // rbx
  char *v3; // rbp
  char *v4; // rdi
  _BYTE *v5; // rcx
  unsigned int v6; // eax

  v0 = (char *)calloc_base(0x40ui64, 0x48ui64);
  v1 = 0i64;
  v2 = v0;
  if ( v0 )
  {
    v3 = v0 + 4608;
    if ( v0 != v0 + 4608 )
    {
      v4 = v0 + 48;
      do
      {
        InitializeCriticalSectionEx((LPCRITICAL_SECTION)(v4 - 48), 0xFA0u, 0);
        *((_QWORD *)v4 - 1) = -1i64;
        v5 = v4 + 14;
        v4[13] &= 0xF8u;
        v6 = 0;
        *(_QWORD *)v4 = 0i64;
        *((_DWORD *)v4 + 2) = 168427520;
        v4[12] = 10;
        do
        {
          *v5 = 0;
          ++v6;
          ++v5;
        }
        while ( v6 < 5 );
        v4 += 72;
      }
      while ( v4 - 48 != v3 );
    }
    v1 = v2;
  }
  sub_140018D90(0i64);
  return v1;
}


// --- Function: sub_14002212C ---
void __fastcall sub_14002212C(LPVOID lpMem)
{
  struct _RTL_CRITICAL_SECTION *v1; // rsi
  struct _RTL_CRITICAL_SECTION *v3; // rdi

  if ( lpMem )
  {
    v1 = (struct _RTL_CRITICAL_SECTION *)((char *)lpMem + 4608);
    v3 = (struct _RTL_CRITICAL_SECTION *)lpMem;
    if ( lpMem != (char *)lpMem + 4608 )
    {
      do
      {
        DeleteCriticalSection(v3);
        v3 = (struct _RTL_CRITICAL_SECTION *)((char *)v3 + 72);
      }
      while ( v3 != v1 );
    }
    sub_140018D90(lpMem);
  }
}


// --- Function: sub_14002217C ---
__int64 __fastcall sub_14002217C(unsigned int a1)
{
  unsigned int v3; // edi
  __int64 v4; // rbx
  int v5; // eax
  char *v6; // rax

  if ( a1 < 0x2000 )
  {
    v3 = 0;
    _vcrt_lock(7i64);
    v4 = 0i64;
    v5 = dword_140041CD0;
    while ( (int)a1 >= v5 )
    {
      if ( !qword_1400418D0[v4] )
      {
        v6 = sub_140022084();
        qword_1400418D0[v4] = (__int64)v6;
        if ( !v6 )
        {
          v3 = 12;
          break;
        }
        v5 = dword_140041CD0 + 64;
        dword_140041CD0 += 64;
      }
      ++v4;
    }
    _vcrt_unlock(7i64);
    return v3;
  }
  else
  {
    *(_DWORD *)sub_140012138() = 9;
    invalid_parameter_noinfo();
    return 9i64;
  }
}


// --- Function: sub_140022224 ---
void __fastcall sub_140022224(int a1)
{
  EnterCriticalSection((LPCRITICAL_SECTION)(qword_1400418D0[(__int64)a1 >> 6] + 72i64 * (a1 & 0x3F)));
}


// --- Function: sub_14002224C ---
void __fastcall sub_14002224C(int a1)
{
  LeaveCriticalSection((LPCRITICAL_SECTION)(qword_1400418D0[(__int64)a1 >> 6] + 72i64 * (a1 & 0x3F)));
}


// --- Function: sub_1400223A8 ---
__int64 sub_1400223A8()
{
  if ( !dword_140041E38 )
    dword_140041E38 = 0x4000;
  return 0i64;
}


// --- Function: sub_1400224CC ---
__int64 __fastcall sub_1400224CC(__int64 a1)
{
  _DWORD *v1; // r15
  _DWORD *v3; // r12
  void **v4; // rsi
  LPVOID *v5; // rbx
  __int64 result; // rax
  void **v7; // rcx
  int LocaleInfoA; // ebx
  int v9; // ebx
  int v10; // ebx
  char **v11; // r13
  int v12; // ebx
  int v13; // ebx
  int v14; // ebx
  int v15; // ebx
  int v16; // ebx
  int v17; // ebx
  int v18; // ebx
  int v19; // ebx
  int v20; // ebx
  int v21; // ebx
  int v22; // ebx
  int v23; // ebx
  int v24; // ebx
  int v25; // ebx
  int v26; // ebx
  int v27; // ebx
  int v28; // ebx
  char *v29; // rdx
  char v30; // al
  char *v31; // r8
  char v32; // cl
  volatile signed __int32 *v33; // rax
  volatile signed __int32 *v34; // rcx
  struct __crt_locale_pointers v35; // [rsp+30h] [rbp-10h] BYREF

  v1 = 0i64;
  v35.locinfo = (struct __crt_locale_data *)a1;
  v35.mbcinfo = 0i64;
  if ( *(_QWORD *)(a1 + 320) || *(_QWORD *)(a1 + 328) )
  {
    v4 = (void **)calloc_base(1ui64, 0x98ui64);
    sub_140018D90(0i64);
    if ( !v4 )
      return 1i64;
    v3 = calloc_base(1ui64, 4ui64);
    sub_140018D90(0i64);
    if ( !v3 )
    {
      v7 = v4;
LABEL_8:
      sub_140018D90(v7);
      return 1i64;
    }
    if ( *(_QWORD *)(a1 + 320) )
    {
      v1 = calloc_base(1ui64, 4ui64);
      sub_140018D90(0i64);
      if ( !v1 )
      {
        sub_140018D90(v4);
        v7 = (void **)v3;
        goto LABEL_8;
      }
      LocaleInfoA = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 3));
      v9 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 4)) | LocaleInfoA;
      v10 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 5)) | v9;
      v11 = (char **)(v4 + 7);
      v12 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 6)) | v10;
      v13 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 7)) | v12;
      v14 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 8)) | v13;
      v15 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 9)) | v14;
      v16 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 10)) | v15;
      v17 = _acrt_GetLocaleInfoA(&v35, (__int64)v4 + 81) | v16;
      v18 = _acrt_GetLocaleInfoA(&v35, (__int64)v4 + 82) | v17;
      v19 = _acrt_GetLocaleInfoA(&v35, (__int64)v4 + 83) | v18;
      v20 = _acrt_GetLocaleInfoA(&v35, (__int64)v4 + 84) | v19;
      v21 = _acrt_GetLocaleInfoA(&v35, (__int64)v4 + 85) | v20;
      v22 = _acrt_GetLocaleInfoA(&v35, (__int64)v4 + 86) | v21;
      v23 = _acrt_GetLocaleInfoA(&v35, (__int64)v4 + 87) | v22;
      v24 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 13)) | v23;
      v25 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 14)) | v24;
      v26 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 15)) | v25;
      v27 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 16)) | v26;
      v28 = _acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 17)) | v27;
      if ( v28 | (unsigned int)_acrt_GetLocaleInfoA(&v35, (__int64)(v4 + 18)) )
      {
        _acrt_locale_free_monetary(v4);
        sub_140018D90(v4);
        sub_140018D90(v3);
        sub_140018D90(v1);
        return 1i64;
      }
      v29 = *v11;
      v30 = **v11;
      if ( v30 )
      {
        do
        {
          if ( (unsigned __int8)(v30 - 48) > 9u )
          {
            if ( v30 == 59 )
            {
              v31 = v29;
              do
              {
                v32 = v31[1];
                *v31++ = v32;
              }
              while ( v32 );
              goto LABEL_18;
            }
          }
          else
          {
            *v29 = v30 - 48;
          }
          ++v29;
LABEL_18:
          v30 = *v29;
        }
        while ( *v29 );
      }
    }
    else
    {
      *(_OWORD *)v4 = *(_OWORD *)&off_14003F1F0;
      *((_OWORD *)v4 + 1) = *((_OWORD *)&off_14003F1F0 + 1);
      *((_OWORD *)v4 + 2) = *((_OWORD *)&off_14003F1F0 + 2);
      *((_OWORD *)v4 + 3) = *((_OWORD *)&off_14003F1F0 + 3);
      *((_OWORD *)v4 + 4) = *((_OWORD *)&off_14003F1F0 + 4);
      *((_OWORD *)v4 + 5) = *((_OWORD *)&off_14003F1F0 + 5);
      *((_OWORD *)v4 + 6) = *((_OWORD *)&off_14003F1F0 + 6);
      *((_OWORD *)v4 + 7) = *((_OWORD *)&off_14003F1F0 + 7);
      *((_OWORD *)v4 + 8) = *((_OWORD *)&off_14003F1F0 + 8);
      v4[18] = *(&off_14003F1F0 + 18);
    }
    v5 = (LPVOID *)(a1 + 248);
    *v4 = **(void ***)(a1 + 248);
    v4[1] = *(void **)(*(_QWORD *)(a1 + 248) + 8i64);
    v4[2] = *(void **)(*(_QWORD *)(a1 + 248) + 16i64);
    v4[11] = *(void **)(*(_QWORD *)(a1 + 248) + 88i64);
    v4[12] = *(void **)(*(_QWORD *)(a1 + 248) + 96i64);
    *v3 = 1;
    if ( v1 )
      *v1 = 1;
    goto LABEL_27;
  }
  v3 = 0i64;
  v4 = &off_14003F1F0;
  v5 = (LPVOID *)(a1 + 248);
LABEL_27:
  v33 = *(volatile signed __int32 **)(a1 + 240);
  if ( v33 )
    _InterlockedDecrement(v33);
  v34 = *(volatile signed __int32 **)(a1 + 224);
  if ( v34 )
  {
    if ( _InterlockedExchangeAdd(v34, 0xFFFFFFFF) == 1 )
    {
      sub_140018D90(*v5);
      sub_140018D90(*(LPVOID *)(a1 + 224));
    }
  }
  *(_QWORD *)(a1 + 240) = v1;
  result = 0i64;
  *(_QWORD *)(a1 + 224) = v3;
  *v5 = v4;
  return result;
}


// --- Function: sub_140022A54 ---
__int64 __fastcall sub_140022A54(__int64 a1)
{
  _DWORD *v2; // r15
  void **v3; // rsi
  LPVOID *v4; // r13
  unsigned int v5; // er14
  __int64 result; // rax
  __int64 v7; // rax
  void **v8; // rcx
  _DWORD *v9; // r12
  int LocaleInfoA; // ebx
  int v11; // ebx
  int v12; // ebx
  int v13; // ebx
  _BYTE *v14; // rdx
  char v15; // al
  _BYTE *v16; // r8
  char v17; // cl
  volatile signed __int32 *v18; // rax
  volatile signed __int32 *v19; // rcx
  struct __crt_locale_pointers v20; // [rsp+30h] [rbp-38h] BYREF

  v20.locinfo = (struct __crt_locale_data *)a1;
  v20.mbcinfo = 0i64;
  if ( !*(_QWORD *)(a1 + 328) && !*(_QWORD *)(a1 + 320) )
  {
    v2 = 0i64;
    v3 = &off_14003F1F0;
    v4 = (LPVOID *)(a1 + 248);
    goto LABEL_26;
  }
  v5 = 1;
  v3 = (void **)calloc_base(1ui64, 0x98ui64);
  if ( !v3 )
    return v5;
  v4 = (LPVOID *)(a1 + 248);
  v7 = *(_QWORD *)(a1 + 248);
  *(_OWORD *)v3 = *(_OWORD *)v7;
  *((_OWORD *)v3 + 1) = *(_OWORD *)(v7 + 16);
  *((_OWORD *)v3 + 2) = *(_OWORD *)(v7 + 32);
  *((_OWORD *)v3 + 3) = *(_OWORD *)(v7 + 48);
  *((_OWORD *)v3 + 4) = *(_OWORD *)(v7 + 64);
  *((_OWORD *)v3 + 5) = *(_OWORD *)(v7 + 80);
  *((_OWORD *)v3 + 6) = *(_OWORD *)(v7 + 96);
  *((_OWORD *)v3 + 7) = *(_OWORD *)(v7 + 112);
  *((_OWORD *)v3 + 8) = *(_OWORD *)(v7 + 128);
  v3[18] = *(void **)(v7 + 144);
  v2 = malloc_base(4ui64);
  sub_140018D90(0i64);
  if ( !v2 )
  {
    v8 = v3;
LABEL_8:
    sub_140018D90(v8);
    return v5;
  }
  *v2 = 0;
  if ( *(_QWORD *)(a1 + 328) )
  {
    v9 = malloc_base(4ui64);
    sub_140018D90(0i64);
    if ( !v9 )
    {
      sub_140018D90(v3);
LABEL_14:
      v8 = (void **)v2;
      goto LABEL_8;
    }
    *v9 = 0;
    LocaleInfoA = _acrt_GetLocaleInfoA(&v20, (__int64)v3);
    v11 = _acrt_GetLocaleInfoA(&v20, (__int64)(v3 + 1)) | LocaleInfoA;
    v12 = _acrt_GetLocaleInfoA(&v20, (__int64)(v3 + 2)) | v11;
    v13 = _acrt_GetLocaleInfoA(&v20, (__int64)(v3 + 11)) | v12;
    if ( v13 | (unsigned int)_acrt_GetLocaleInfoA(&v20, (__int64)(v3 + 12)) )
    {
      _acrt_locale_free_numeric(v3);
      sub_140018D90(v3);
      sub_140018D90(v9);
      v5 = -1;
      goto LABEL_14;
    }
    v14 = v3[2];
    while ( 1 )
    {
      v15 = *v14;
      if ( !*v14 )
      {
        *v2 = 1;
        *v9 = 1;
        goto LABEL_27;
      }
      if ( (unsigned __int8)(v15 - 48) <= 9u )
        break;
      if ( v15 == 59 )
      {
        v16 = v14;
        do
        {
          v17 = v16[1];
          *v16++ = v17;
        }
        while ( v17 );
      }
      else
      {
LABEL_18:
        ++v14;
      }
    }
    *v14 = v15 - 48;
    goto LABEL_18;
  }
  *v3 = off_14003F1F0;
  v3[1] = off_14003F1F8;
  v3[2] = off_14003F200;
  v3[11] = off_14003F248;
  v3[12] = off_14003F250;
  *v2 = 1;
LABEL_26:
  v9 = 0i64;
LABEL_27:
  v18 = *(volatile signed __int32 **)(a1 + 232);
  if ( v18 )
    _InterlockedDecrement(v18);
  v19 = *(volatile signed __int32 **)(a1 + 224);
  if ( v19 )
  {
    if ( _InterlockedExchangeAdd(v19, 0xFFFFFFFF) == 1 )
    {
      sub_140018D90(*(LPVOID *)(a1 + 224));
      sub_140018D90(*v4);
    }
  }
  *(_QWORD *)(a1 + 232) = v9;
  result = 0i64;
  *(_QWORD *)(a1 + 224) = v2;
  *v4 = v3;
  return result;
}


// --- Function: sub_140022D3C ---
void __fastcall sub_140022D3C(LPVOID *a1, __int64 a2)
{
  LPVOID *v2; // rdi
  LPVOID *i; // rbx

  v2 = &a1[a2];
  for ( i = a1; i != v2; ++i )
    sub_140018D90(*i);
}


// --- Function: sub_140023260 ---
__int64 __fastcall sub_140023260(_WORD *a1, __int64 a2, char *a3, __int64 a4)
{
  __int64 v4; // rbx
  __int64 v5; // rdi
  _WORD *v6; // r11
  __int64 v8; // r10
  signed __int64 v9; // r8
  __int16 v10; // ax
  __int16 v11; // ax

  v4 = a4;
  v5 = a2;
  v6 = a1;
  if ( a4 )
  {
    if ( !a1 )
    {
LABEL_10:
      *(_DWORD *)sub_140012138() = 22;
      invalid_parameter_noinfo();
      return 22i64;
    }
  }
  else if ( !a1 )
  {
    if ( !a2 )
      return (unsigned int)a4;
    goto LABEL_10;
  }
  if ( !a2 )
    goto LABEL_10;
  if ( a4 && !a3 )
  {
    *a1 = 0;
    goto LABEL_10;
  }
  v8 = a4;
  while ( *a1 )
  {
    ++a1;
    if ( !--a2 )
    {
      *v6 = 0;
      goto LABEL_10;
    }
  }
  LODWORD(a4) = 0;
  if ( v4 == -1 )
  {
    v9 = a3 - (char *)a1;
    do
    {
      v10 = *(_WORD *)((char *)a1 + v9);
      *a1++ = v10;
      if ( !v10 )
        break;
      --a2;
    }
    while ( a2 );
  }
  else
  {
    if ( v4 )
    {
      while ( 1 )
      {
        v11 = *(_WORD *)a3;
        a3 += 2;
        *a1++ = v11;
        if ( !v11 )
          return (unsigned int)a4;
        if ( --a2 )
        {
          if ( --v8 )
            continue;
        }
        break;
      }
    }
    if ( !v8 )
      *a1 = 0;
  }
  if ( a2 )
    return (unsigned int)a4;
  if ( v4 == -1 )
  {
    v6[v5 - 1] = 0;
    return 80i64;
  }
  else
  {
    *v6 = 0;
    *(_DWORD *)sub_140012138() = 34;
    invalid_parameter_noinfo();
    return 34i64;
  }
}


// --- Function: sub_1400233A0 ---
__int64 __fastcall sub_1400233A0(unsigned __int16 *a1, __int64 a2)
{
  unsigned __int16 v2; // ax
  unsigned __int16 *i; // rbx

  v2 = *a1;
  for ( i = a1; v2; ++i )
  {
    if ( sub_14002965C(a2, v2) )
      break;
    v2 = i[1];
  }
  return i - a1;
}


// --- Function: sub_140023400 ---
unsigned __int16 *__fastcall sub_140023400(unsigned __int16 *a1, __int64 a2)
{
  unsigned __int16 v2; // ax
  unsigned __int16 *v4; // rbx

  v2 = *a1;
  v4 = a1;
  if ( !*a1 )
    return 0i64;
  while ( !sub_14002965C(a2, v2) )
  {
    v2 = v4[1];
    ++v4;
    if ( !v2 )
      return 0i64;
  }
  return v4;
}


// --- Function: sub_140023684 ---
void __fastcall sub_140023684(LPVOID lpMem)
{
  if ( lpMem && lpMem != &off_140032DC0 && !*((_DWORD *)lpMem + 87) )
  {
    _acrt_locale_free_time();
    sub_140018D90(lpMem);
  }
}


// --- Function: sub_1400239DC ---
__int64 __fastcall sub_1400239DC(__int64 a1)
{
  __int16 *v1; // rdx
  __int64 v2; // r8
  int v4; // ecx
  int v5; // er9
  __int16 v6; // r8
  __int64 result; // rax

  v1 = *(__int16 **)a1;
  v2 = -1i64;
  do
    ++v2;
  while ( v1[v2] );
  *(_DWORD *)(a1 + 24) = v2 == 3;
  if ( v2 == 3 )
  {
    v4 = 2;
  }
  else
  {
    v5 = 0;
    if ( v1 )
    {
      while ( 1 )
      {
        v6 = *v1++;
        if ( (unsigned __int16)(v6 - 65) > 0x19u && (unsigned __int16)(v6 - 97) > 0x19u )
          break;
        ++v5;
      }
      v4 = v5;
    }
    else
    {
      v4 = 0;
    }
  }
  *(_DWORD *)(a1 + 20) = v4;
  result = sub_1400191B0((__int64)LanguageEnumProcEx, 3u, 0i64, 0i64);
  if ( (*(_BYTE *)(a1 + 16) & 4) == 0 )
    *(_DWORD *)(a1 + 16) = 0;
  return result;
}


// --- Function: sub_140023A74 ---
__int64 __fastcall sub_140023A74(__int64 a1)
{
  __int64 v2; // rax
  _QWORD *v3; // rbx
  __int64 v5; // rdi
  int v6; // eax
  int v7; // ecx
  __int64 v8; // r9
  int v9; // eax
  _WORD *v10; // rcx
  __int64 v11; // rcx
  __int16 *v12; // rcx
  int v13; // er8
  __int16 v14; // dx
  __int64 v15; // rax
  WCHAR v16[64]; // [rsp+30h] [rbp-98h] BYREF

  v2 = sub_140019FF4();
  v3 = (_QWORD *)(v2 + 152);
  if ( !sub_140019280(a1, *(_DWORD *)(v2 + 180) != 0 ? 7 : 4098, v16, 0x40u) )
    goto LABEL_2;
  v5 = -1i64;
  if ( !(unsigned int)sub_14001FEF0(v3[1], (__int64)v16) )
  {
    if ( !sub_140019280(a1, *((_DWORD *)v3 + 6) != 0 ? 3 : 4097, v16, 0x40u) )
      goto LABEL_2;
    v6 = sub_14001FEF0(*v3, (__int64)v16);
    v7 = *((_DWORD *)v3 + 4);
    if ( v6 )
    {
      if ( (v7 & 2) != 0 )
        goto LABEL_20;
      if ( !*((_DWORD *)v3 + 5) || (unsigned int)sub_1400278F0(*v3, v16, *((int *)v3 + 5)) )
      {
        if ( (v3[2] & 1) != 0 || !(unsigned int)TestDefaultCountry(a1) )
          goto LABEL_20;
        *((_DWORD *)v3 + 4) |= 1u;
        v8 = -1i64;
        do
          ++v8;
        while ( *(_WORD *)(a1 + 2 * v8) );
      }
      else
      {
        *((_DWORD *)v3 + 4) |= 2u;
        v8 = -1i64;
        do
          ++v8;
        while ( *(_WORD *)(a1 + 2 * v8) );
      }
    }
    else
    {
      v8 = -1i64;
      *((_DWORD *)v3 + 4) = v7 | 0x304;
      do
        ++v8;
      while ( *(_WORD *)(a1 + 2 * v8) );
    }
    if ( (unsigned int)sub_140021F40((_WORD *)v3 + 300, 85i64, a1, v8 + 1) )
      goto LABEL_46;
  }
LABEL_20:
  if ( (v3[2] & 0x300) == 768 )
    return (v3[2] & 4) == 0;
  if ( !sub_140019280(a1, *((_DWORD *)v3 + 6) != 0 ? 3 : 4097, v16, 0x40u) )
  {
LABEL_2:
    *((_DWORD *)v3 + 4) = 0;
    return 1i64;
  }
  if ( !(unsigned int)sub_14001FEF0(*v3, (__int64)v16) )
  {
    v9 = *((_DWORD *)v3 + 4) | 0x200;
    *((_DWORD *)v3 + 4) = v9;
    if ( !*((_DWORD *)v3 + 6) )
    {
      if ( !*((_DWORD *)v3 + 5) )
        goto LABEL_43;
      v11 = -1i64;
      do
        ++v11;
      while ( *(_WORD *)(*v3 + 2 * v11) );
      if ( (_DWORD)v11 == *((_DWORD *)v3 + 5) )
      {
        if ( !(unsigned int)TestDefaultCountry(a1) )
        {
          v12 = (__int16 *)*v3;
          v13 = 0;
          if ( *v3 )
          {
            while ( 1 )
            {
              v14 = *v12++;
              if ( (unsigned __int16)(v14 - 65) > 0x19u && (unsigned __int16)(v14 - 97) > 0x19u )
                break;
              ++v13;
            }
          }
          v15 = -1i64;
          do
            ++v15;
          while ( *(_WORD *)(*v3 + 2 * v15) );
          if ( v13 == (_DWORD)v15 )
            return (v3[2] & 4) == 0;
        }
        *((_DWORD *)v3 + 4) |= 0x100u;
        v10 = v3 + 75;
        if ( *((_WORD *)v3 + 300) )
          return (v3[2] & 4) == 0;
        do
          ++v5;
        while ( *(_WORD *)(a1 + 2 * v5) );
      }
      else
      {
LABEL_43:
        v10 = v3 + 75;
        *((_DWORD *)v3 + 4) = v9 | 0x100;
        if ( *((_WORD *)v3 + 300) )
          return (v3[2] & 4) == 0;
        do
          ++v5;
        while ( *(_WORD *)(a1 + 2 * v5) );
      }
LABEL_41:
      if ( !(unsigned int)sub_140021F40(v10, 85i64, a1, v5 + 1) )
        return (v3[2] & 4) == 0;
LABEL_46:
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    v10 = v3 + 75;
    *((_DWORD *)v3 + 4) = v9 | 0x100;
    if ( !*((_WORD *)v3 + 300) )
    {
      do
        ++v5;
      while ( *(_WORD *)(a1 + 2 * v5) );
      goto LABEL_41;
    }
  }
  return (v3[2] & 4) == 0;
}


// --- Function: sub_140023E54 ---
int __fastcall sub_140023E54(__int16 *a1, __int64 a2)
{
  LCTYPE v4; // edx
  int result; // eax
  int v6; // [rsp+30h] [rbp+8h] BYREF

  v6 = 0;
  if ( a1 && *a1 && (unsigned int)sub_140027B00(a1, L"ACP") )
  {
    if ( !(unsigned int)sub_14001FEF0((__int64)a1, (__int64)L"utf8")
      || !(unsigned int)sub_14001FEF0((__int64)a1, (__int64)L"utf-8") )
    {
      return 65001;
    }
    if ( (unsigned int)sub_140027B00(a1, L"OCP") )
      return sub_140018C20(a1);
    v4 = 536870923;
  }
  else
  {
    v4 = 536875012;
  }
  result = sub_140019280(a2 + 600, v4, (WCHAR *)&v6, 2u);
  if ( result )
  {
    result = v6;
    if ( v6 < 3 )
      return 65001;
  }
  return result;
}


// --- Function: sub_14002401C ---
__int64 __fastcall sub_14002401C(_WORD *a1, int *a2, WCHAR *a3)
{
  __int64 v6; // rax
  __int64 v7; // rbp
  _WORD **v8; // rbx
  __int64 v9; // r12
  _WORD **v10; // rsi
  UINT ACP; // eax
  int v12; // ebx
  __int64 v13; // r9

  v6 = sub_140019FF4();
  v7 = v6;
  v8 = (_WORD **)(v6 + 152);
  *(_DWORD *)(v6 + 168) = 0;
  v9 = v6 + 752;
  *(_QWORD *)(v6 + 152) = a1;
  v10 = (_WORD **)(v6 + 160);
  *(_WORD *)(v6 + 752) = 0;
  *(_QWORD *)(v6 + 160) = a1 + 64;
  if ( a1[64] )
    TranslateName(&off_1400339F0, 22i64, v6 + 160);
  if ( !**v8 )
  {
    GetLocaleNameFromDefault(v8);
    goto LABEL_13;
  }
  if ( **v10 )
    GetLocaleNameFromLangCountry(v8);
  else
    sub_1400239DC((__int64)v8);
  if ( !*(_DWORD *)(v7 + 168) )
  {
    if ( (unsigned int)TranslateName(&off_1400335D0, 64i64, v8) )
    {
      if ( **v10 )
        GetLocaleNameFromLangCountry(v8);
      else
        sub_1400239DC((__int64)v8);
    }
LABEL_13:
    if ( !*(_DWORD *)(v7 + 168) )
      return 0i64;
  }
  if ( !a1 || *a1 || a1[128] )
    ACP = sub_140023E54((__int16 *)((unsigned __int64)(a1 + 128) & -(__int64)(a1 != 0i64)), (__int64)v8);
  else
    ACP = GetACP();
  v12 = ACP;
  if ( ACP && ACP != 65000 && IsValidCodePage((unsigned __int16)ACP) )
  {
    if ( a2 )
      *a2 = v12;
    if ( !a3 )
      return 1i64;
    v13 = -1i64;
    a3[144] = 0;
    do
      ++v13;
    while ( *(_WORD *)(v9 + 2 * v13) );
    if ( (unsigned int)sub_140021F40(a3 + 144, 85i64, v9, v13 + 1) )
      goto LABEL_38;
    if ( sub_140019280((__int64)(a3 + 144), 0x1001u, a3, 0x40u)
      && sub_140019280((__int64)(a3 + 144), 0x1002u, a3 + 64, 0x40u)
      && (!sub_14002965C(a3 + 64, 95i64) && !sub_14002965C(a3 + 64, 46i64)
       || sub_140019280((__int64)(a3 + 144), 7u, a3 + 64, 0x40u)) )
    {
      if ( v12 != 65001 )
      {
        itow_s(v12, a3 + 128, 0x10ui64, 10);
        return 1i64;
      }
      if ( !(unsigned int)sub_140021F40(a3 + 128, 16i64, (__int64)L"utf8", 5i64) )
        return 1i64;
LABEL_38:
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
  }
  return 0i64;
}


// --- Function: sub_140024450 ---
BOOL __fastcall sub_140024450(_DWORD *a1)
{
  __int64 v2; // rax
  __int64 v3; // r8
  __int16 *v4; // rdx
  int v5; // ecx
  int i; // er9
  __int16 v7; // r8
  BOOL result; // eax

  v2 = sub_140019FF4();
  v3 = -1i64;
  v4 = *(__int16 **)(v2 + 152);
  do
    ++v3;
  while ( v4[v3] );
  v5 = 2;
  *(_DWORD *)(v2 + 176) = v3 == 3;
  if ( v3 != 3 )
  {
    for ( i = 0; ; ++i )
    {
      v7 = *v4++;
      if ( (unsigned __int16)(v7 - 65) > 0x19u && (unsigned __int16)(v7 - 97) > 0x19u )
        break;
    }
    v5 = i;
  }
  *(_DWORD *)(v2 + 172) = v5;
  result = EnumSystemLocalesW(LanguageEnumProc, 1u);
  if ( (*(_BYTE *)a1 & 4) == 0 )
    *a1 = 0;
  return result;
}


// --- Function: sub_1400244E8 ---
__int64 __fastcall sub_1400244E8(LPWSTR a1)
{
  _QWORD *v2; // rsi
  int *v3; // rdi
  LCID v4; // ebx
  __int64 v5; // rbp
  int v6; // eax
  int v7; // ecx
  __int64 v8; // rax
  unsigned int v9; // ecx
  _WORD *v10; // rax
  int v11; // eax
  __int64 v12; // rdx
  WCHAR LCData[120]; // [rsp+20h] [rbp-118h] BYREF

  v2 = (_QWORD *)(sub_140019FF4() + 152);
  v3 = *(int **)(sub_140019FF4() + 928);
  v4 = sub_140024834(a1);
  if ( !GetLocaleInfoW(v4, *((_DWORD *)v2 + 7) != 0 ? 7 : 4098, LCData, 120) )
    goto LABEL_37;
  v5 = -1i64;
  if ( !(unsigned int)sub_14001FEF0(v2[1], (__int64)LCData) )
  {
    if ( !GetLocaleInfoW(v4, *((_DWORD *)v2 + 6) != 0 ? 3 : 4097, LCData, 120) )
      goto LABEL_37;
    v6 = sub_14001FEF0(*v2, (__int64)LCData);
    v7 = *v3;
    if ( v6 )
    {
      if ( (v7 & 2) == 0 )
      {
        if ( !*((_DWORD *)v2 + 5) || (unsigned int)sub_1400278F0(*v2, LCData, *((int *)v2 + 5)) )
        {
          if ( (*(_BYTE *)v3 & 1) == 0 )
          {
            v9 = 0;
            v10 = &unk_1400345A8;
            while ( (_WORD)v4 != *v10 )
            {
              ++v9;
              ++v10;
              if ( v9 >= 0xA )
              {
                *v3 |= 1u;
                goto LABEL_18;
              }
            }
          }
        }
        else
        {
          *v3 |= 2u;
          v8 = -1i64;
          v3[2] = v4;
          do
            ++v8;
          while ( *(_WORD *)(*v2 + 2 * v8) );
          if ( (_DWORD)v8 == *((_DWORD *)v2 + 5) )
            v3[1] = v4;
        }
      }
    }
    else
    {
      v3[1] = v4;
      *v3 = v7 | 0x304;
LABEL_18:
      v3[2] = v4;
    }
  }
  if ( (*v3 & 0x300) == 768 )
    return (*v3 & 4) == 0;
  if ( GetLocaleInfoW(v4, *((_DWORD *)v2 + 6) != 0 ? 3 : 4097, LCData, 120) )
  {
    if ( (unsigned int)sub_14001FEF0(*v2, (__int64)LCData) )
    {
      if ( *((_DWORD *)v2 + 6) || !*((_DWORD *)v2 + 5) || (unsigned int)sub_14001FEF0(*v2, (__int64)LCData) )
        return (*v3 & 4) == 0;
      v12 = 0i64;
    }
    else
    {
      v11 = *v3 | 0x200;
      *v3 = v11;
      if ( *((_DWORD *)v2 + 6) || !*((_DWORD *)v2 + 5) )
        goto LABEL_23;
      do
        ++v5;
      while ( *(_WORD *)(*v2 + 2 * v5) );
      if ( (_DWORD)v5 != *((_DWORD *)v2 + 5) )
      {
LABEL_23:
        *v3 = v11 | 0x100;
        goto LABEL_34;
      }
      v12 = 1i64;
    }
    if ( (unsigned int)sub_140024938(v4, v12, v3) )
    {
      *v3 |= 0x100u;
LABEL_34:
      if ( !v3[1] )
        v3[1] = v4;
    }
    return (*v3 & 4) == 0;
  }
LABEL_37:
  *v3 = 0;
  return 1i64;
}


// --- Function: sub_140024834 ---
__int64 __fastcall sub_140024834(unsigned __int16 *a1)
{
  unsigned __int16 v1; // dx
  unsigned __int16 *v2; // r8
  unsigned int v3; // er9
  __int16 v4; // ax
  int v5; // ecx

  v1 = *a1;
  v2 = a1 + 1;
  v3 = 0;
  while ( v1 )
  {
    if ( (unsigned __int16)(v1 - 97) > 5u )
    {
      if ( (unsigned __int16)(v1 - 65) > 5u )
        goto LABEL_7;
      v4 = -7;
    }
    else
    {
      v4 = -39;
    }
    v1 += v4;
LABEL_7:
    v5 = v1;
    v1 = *v2;
    v3 = v5 + 16 * v3 - 48;
    ++v2;
  }
  return v3;
}


// --- Function: sub_140024884 ---
UINT __fastcall sub_140024884(__int16 *a1, __int64 a2)
{
  UINT result; // eax
  UINT LCData; // [rsp+30h] [rbp+8h] BYREF

  LCData = 0;
  if ( a1 && *a1 && (unsigned int)sub_140027B00(a1, L"ACP") )
  {
    if ( (unsigned int)sub_140027B00(a1, L"OCP") )
      return sub_140018C20(a1);
    if ( GetLocaleInfoW(*(_DWORD *)(a2 + 8), 0x2000000Bu, (LPWSTR)&LCData, 2) )
      return LCData;
    return 0;
  }
  if ( !GetLocaleInfoW(*(_DWORD *)(a2 + 8), 0x20001004u, (LPWSTR)&LCData, 2) )
    return 0;
  result = LCData;
  if ( !LCData )
    return GetACP();
  return result;
}


// --- Function: sub_140024938 ---
__int64 __fastcall sub_140024938(int a1, int a2)
{
  unsigned int v2; // ebx
  __int64 v5; // rsi
  __int16 *v6; // r9
  int v7; // er8
  __int16 v8; // dx
  __int16 *v9; // rcx
  __int64 v10; // rax
  int LCData; // [rsp+30h] [rbp+8h] BYREF

  v2 = 0;
  LCData = 0;
  v5 = sub_140019FF4();
  if ( !GetLocaleInfoW(a1 & 0x3FF | 0x400, 0x20000001u, (LPWSTR)&LCData, 2) )
    return 0i64;
  if ( a1 == LCData || !a2 )
    return 1i64;
  v6 = *(__int16 **)(v5 + 152);
  v7 = 0;
  v8 = *v6;
  v9 = v6 + 1;
  while ( (unsigned __int16)(v8 - 65) <= 0x19u || (unsigned __int16)(v8 - 97) <= 0x19u )
  {
    v8 = *v9;
    ++v7;
    ++v9;
  }
  v10 = -1i64;
  do
    ++v10;
  while ( v6[v10] );
  LOBYTE(v2) = v7 != (_DWORD)v10;
  return v2;
}


// --- Function: sub_1400249F4 ---
char __fastcall sub_1400249F4(__int64 a1, int a2, __int64 *a3)
{
  int v3; // esi
  int v5; // ebx
  __int64 v7; // r15
  int v8; // eax
  int v9; // ecx

  v3 = 0;
  v5 = a2;
  if ( a2 < 0 )
    return 0;
  while ( 1 )
  {
    v7 = (v3 + v5) / 2;
    v8 = sub_14001FEF0(*a3, *(_QWORD *)(16 * v7 + a1));
    if ( !v8 )
      break;
    v9 = v7 - 1;
    if ( v8 >= 0 )
      v9 = v5;
    v5 = v9;
    if ( v8 >= 0 )
      v3 = v7 + 1;
    if ( v3 > v9 )
      return 0;
  }
  *a3 = 16 * v7 + a1 + 8;
  return 1;
}


// --- Function: sub_140024A7C ---
__int64 __fastcall sub_140024A7C(__int64 a1, int *a2, WCHAR *a3)
{
  __int64 v6; // rsi
  _QWORD *v7; // rbx
  _WORD *v8; // rax
  __int64 v9; // rdx
  __int64 v10; // rcx
  UINT v11; // eax
  int v12; // ebx
  LCID Locale[2]; // [rsp+20h] [rbp-20h] BYREF
  LCID UserDefaultLCID; // [rsp+28h] [rbp-18h]

  v6 = sub_140019FF4();
  *(_QWORD *)Locale = 0i64;
  UserDefaultLCID = 0;
  v7 = (_QWORD *)(v6 + 160);
  *(_QWORD *)(sub_140019FF4() + 928) = Locale;
  *(_QWORD *)(v6 + 152) = a1;
  *(_QWORD *)(v6 + 160) = a1 + 128;
  if ( a1 != -128 && *(_WORD *)(a1 + 128) )
    sub_1400249F4((__int64)&off_1400339F0, 22, (__int64 *)(v6 + 160));
  Locale[0] = 0;
  v8 = *(_WORD **)(v6 + 152);
  if ( !v8 || !*v8 )
  {
    if ( *v7 && *(_WORD *)*v7 )
    {
      v9 = sub_140019FF4();
      v10 = -1i64;
      do
        ++v10;
      while ( *(_WORD *)(*(_QWORD *)(v9 + 160) + 2 * v10) );
      *(_DWORD *)(v9 + 180) = v10 == 3;
      EnumSystemLocalesW(CountryEnumProc, 1u);
      if ( (Locale[0] & 4) == 0 )
        Locale[0] = 0;
    }
    else
    {
      Locale[0] = 260;
      UserDefaultLCID = GetUserDefaultLCID();
      Locale[1] = UserDefaultLCID;
    }
LABEL_23:
    if ( !Locale[0] )
      return 0i64;
    goto LABEL_24;
  }
  if ( *v7 && *(_WORD *)*v7 )
    GetLcidFromLangCountry(Locale);
  else
    sub_140024450(Locale);
  if ( !Locale[0] )
  {
    if ( sub_1400249F4((__int64)&off_1400335D0, 64, (__int64 *)(v6 + 152)) )
    {
      if ( *v7 && *(_WORD *)*v7 )
        GetLcidFromLangCountry(Locale);
      else
        sub_140024450(Locale);
    }
    goto LABEL_23;
  }
LABEL_24:
  v11 = sub_140024884((__int16 *)((a1 + 256) & -(__int64)(a1 != 0)), (__int64)Locale);
  v12 = v11;
  if ( v11 && IsValidCodePage((unsigned __int16)v11) && IsValidLocale(Locale[1], 1u) )
  {
    if ( a2 )
      *a2 = v12;
    sub_1400193F4(Locale[1], v6 + 752, 0x55u, 0);
    if ( !a3 )
      return 1i64;
    sub_1400193F4(Locale[1], (__int64)(a3 + 144), 0x55u, 0);
    if ( GetLocaleInfoW(Locale[1], 0x1001u, a3, 64) && GetLocaleInfoW(UserDefaultLCID, 0x1002u, a3 + 64, 64) )
    {
      itow_s(v12, a3 + 128, 0x10ui64, 10);
      return 1i64;
    }
  }
  return 0i64;
}


// --- Function: sub_140024CFC ---
__int64 __fastcall sub_140024CFC(int a1, _WORD *a2, int a3)
{
  __int64 v3; // rdi
  int v6; // er9
  int v7; // er10
  int v8; // eax
  __int64 v9; // rcx
  int v10; // edx
  int v11; // ecx
  int v12; // eax
  _WORD *v14; // rbp
  int v15; // eax
  int v16; // ebx

  v3 = a3;
  if ( (a1 & 0xFFFFF3FF) == 0 && a1 != 3072 || !a2 && (int)v3 > 0 || (int)v3 < 0 )
    return 0i64;
  v6 = 0;
  v7 = 227;
  while ( 1 )
  {
    v8 = (v7 + v6) / 2;
    v9 = 4i64 * v8;
    v10 = a1 - dword_1400345C0[v9];
    if ( a1 == dword_1400345C0[v9] )
      break;
    v11 = v8 - 1;
    if ( v10 >= 0 )
      v11 = v7;
    v12 = v8 + 1;
    v7 = v11;
    if ( v10 >= 0 )
      v6 = v12;
    if ( v6 > v11 )
      return 0i64;
  }
  if ( v8 < 0 )
    return 0i64;
  v14 = *(_WORD **)&dword_1400345C0[4 * v8 + 2];
  v15 = sub_140015C60(v14, 0x55ui64);
  v16 = v15;
  if ( (int)v3 > 0 )
  {
    if ( v15 < (int)v3 )
    {
      if ( (unsigned int)sub_14001F460(a2, v3, (__int64)v14) )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      return (unsigned int)(v16 + 1);
    }
    return 0i64;
  }
  return (unsigned int)(v16 + 1);
}


// --- Function: sub_140024DE4 ---
__int64 __fastcall sub_140024DE4(__int64 a1)
{
  int v2; // ebx
  int v3; // esi
  __int64 v4; // rbp
  int v5; // eax
  int v6; // ecx
  unsigned __int64 v8; // rax

  if ( !a1 )
    return 0i64;
  v2 = 0;
  v3 = 227;
  while ( 1 )
  {
    v4 = (v3 + v2) / 2;
    v5 = sub_140027880(a1, *(&off_140036010 + 2 * v4), 85i64);
    if ( !v5 )
      break;
    v6 = v4 - 1;
    if ( v5 >= 0 )
      v6 = v3;
    v3 = v6;
    if ( v5 >= 0 )
      v2 = v4 + 1;
    if ( v2 > v6 )
      return 0i64;
  }
  v8 = dword_140036018[4 * v4];
  if ( (v8 & 0x80000000) == 0i64 && v8 < 0xE4 )
    return (unsigned int)dword_1400345C0[4 * v8];
  else
    return 0i64;
}


// --- Function: sub_140024E8C ---
bool __fastcall sub_140024E8C(char *a1, char *a2, int a3, int a4, int a5)
{
  char *v7; // rbx
  int v10; // eax
  char v11; // cl
  _BYTE *v12; // rax

  v7 = a2;
  if ( !a5 )
    return *a2 >= 53;
  v10 = fegetround();
  if ( v10 )
  {
    if ( v10 == 512 )
    {
      v11 = 1;
      if ( !a4 )
        goto LABEL_19;
      while ( *v7 == 48 )
        ++v7;
      if ( *v7 )
      {
LABEL_19:
        if ( a3 != 45 )
          return v11;
      }
    }
    else
    {
      if ( v10 != 256 )
        return 0;
      v11 = 1;
      if ( !a4 )
        goto LABEL_27;
      while ( *v7 == 48 )
        ++v7;
      if ( *v7 )
      {
LABEL_27:
        if ( a3 == 45 )
          return v11;
      }
    }
    return 0;
  }
  v11 = 1;
  if ( *v7 > 53 )
    return v11;
  if ( *v7 < 53 )
    return 0;
  v12 = v7 + 1;
  if ( !a4 )
    return v11;
  while ( *v12 == 48 )
    ++v12;
  if ( *v12 )
    return v11;
  if ( v7 != a1 )
    return *(v7 - 1) & 1;
  return 0;
}


// --- Function: sub_140024F5C ---
__int64 __fastcall sub_140024F5C(_BYTE *a1, unsigned __int64 a2, int a3, __int64 a4, int a5, int a6, __int64 a7)
{
  unsigned int v9; // ebx
  int v11; // eax
  char *v12; // rcx
  char *v13; // rbx
  char *v14; // rdx
  char v15; // al
  __int64 v16; // r8

  if ( !a1 || !a2 )
    goto LABEL_2;
  v11 = 0;
  *a1 = 0;
  if ( a3 > 0 )
    v11 = a3;
  if ( a2 <= v11 + 1 )
  {
    v9 = 34;
    goto LABEL_3;
  }
  if ( !a4 )
  {
LABEL_2:
    v9 = 22;
LABEL_3:
    *(_DWORD *)(a7 + 44) = v9;
    *(_BYTE *)(a7 + 48) = 1;
    sub_14000FD7C(0i64, 0i64, 0i64, 0, 0i64, a7);
    return v9;
  }
  v12 = *(char **)(a4 + 8);
  v13 = a1 + 1;
  v14 = v12;
  *a1 = 48;
  while ( a3 > 0 )
  {
    v15 = *v14;
    if ( *v14 )
      ++v14;
    else
      v15 = 48;
    *v13++ = v15;
    --a3;
  }
  *v13 = 0;
  if ( a3 >= 0 && sub_140024E8C(v12, v14, *(_DWORD *)a4, a5, a6) )
  {
    while ( *--v13 == 57 )
      *v13 = 48;
    ++*v13;
  }
  if ( *a1 == 49 )
  {
    ++*(_DWORD *)(a4 + 4);
  }
  else
  {
    v16 = -1i64;
    do
      ++v16;
    while ( a1[v16 + 1] );
    sub_140029770(a1, a1 + 1, v16 + 1);
  }
  return 0i64;
}


// --- Function: sub_14002506C ---
__int64 __fastcall sub_14002506C(__int64 a1, int a2, int a3, __int64 a4, _BYTE *a5, __int64 a6)
{
  unsigned int v9; // er15
  int v10; // eax
  const char *v11; // r8
  int v12; // eax
  int v13; // eax
  int v14; // eax
  int v15; // eax
  unsigned int v16; // er12
  double v17; // xmm0_8
  unsigned __int64 v18; // rdi
  unsigned int v19; // edx
  __int64 v20; // r8
  unsigned int v21; // er11
  unsigned int v22; // er8
  bool v23; // zf
  int v24; // ecx
  int v25; // ecx
  unsigned int v26; // er14
  __int64 v27; // r9
  __int64 v28; // rax
  __int64 v29; // rcx
  int v30; // er10
  int v31; // edx
  __int64 v32; // rcx
  rsize_t v33; // r9
  unsigned int v34; // er11
  unsigned int v35; // er8
  int v36; // ecx
  int v37; // ecx
  __int64 v38; // r10
  __int64 v39; // rax
  __int64 v40; // rcx
  int v41; // er9
  int v42; // edx
  __int64 v43; // rcx
  __int64 v44; // r8
  int v45; // eax
  int v46; // eax
  unsigned int v47; // eax
  __int64 v48; // r10
  __int64 v49; // r8
  int v50; // er9
  unsigned int v51; // ecx
  __int64 v52; // rdi
  int v53; // eax
  int v54; // eax
  unsigned int v55; // ecx
  unsigned int v56; // er12
  unsigned int v57; // eax
  int v58; // ecx
  __int64 v59; // rax
  __int64 v60; // rcx
  __int64 v61; // rsi
  __int64 v62; // rdi
  __int64 v63; // rbx
  unsigned int v64; // er9
  unsigned int v65; // eax
  __int64 v66; // r10
  __int64 v67; // r8
  int v68; // er9
  unsigned int v69; // ecx
  unsigned __int64 v70; // r8
  __int64 v71; // r10
  __int64 v72; // r9
  unsigned __int64 v73; // rcx
  char v74; // al
  __int64 v75; // rbx
  unsigned __int64 v76; // r8
  __int64 v77; // r9
  unsigned __int64 v78; // rcx
  unsigned int v79; // ebx
  int *v80; // rcx
  int *v81; // rdx
  __int64 v82; // r10
  __int64 v83; // rsi
  unsigned __int64 v84; // r11
  unsigned int v85; // er8
  __int64 v86; // rbx
  __int64 v87; // rax
  unsigned __int64 v88; // rdx
  __int64 v89; // rdx
  unsigned __int64 v90; // rcx
  unsigned __int64 v91; // r8
  unsigned int v92; // ecx
  unsigned int v93; // eax
  unsigned __int64 v94; // r8
  __int64 v95; // r9
  unsigned __int64 v96; // rcx
  unsigned int v97; // ecx
  unsigned int v98; // eax
  int v99; // ecx
  __int64 v100; // rax
  __int64 v101; // rcx
  __int64 v102; // rsi
  __int64 v103; // rdi
  __int64 v104; // rbx
  unsigned int v105; // er9
  unsigned __int64 v106; // r8
  __int64 v107; // r10
  __int64 v108; // r9
  unsigned __int64 v109; // rcx
  char v110; // al
  __int64 v111; // rbx
  unsigned __int64 v112; // r8
  __int64 v113; // r9
  unsigned __int64 v114; // rcx
  unsigned int v115; // ebx
  int *p_Source; // rcx
  int *v117; // rdx
  __int64 v118; // r10
  __int64 v119; // rsi
  unsigned __int64 v120; // r11
  unsigned int v121; // er8
  __int64 v122; // rbx
  __int64 v123; // rax
  unsigned __int64 v124; // rdx
  __int64 v125; // rdx
  unsigned __int64 v126; // rcx
  unsigned __int64 v127; // r8
  unsigned int v128; // ecx
  unsigned int v129; // eax
  unsigned __int64 v130; // r8
  __int64 v131; // r9
  unsigned __int64 v132; // rcx
  _BYTE *v133; // rsi
  _BYTE *v134; // rbx
  unsigned __int64 v135; // r8
  __int64 v136; // r9
  unsigned __int64 v137; // r8
  int v138; // eax
  int v139; // er10
  unsigned __int64 v140; // r8
  __int64 v141; // r9
  unsigned __int64 v142; // r8
  unsigned int v143; // eax
  __int64 v144; // rdi
  _BYTE *v145; // rdi
  char v146; // si
  unsigned int v147; // er9
  unsigned __int64 v148; // r8
  __int64 v149; // r10
  unsigned __int64 v150; // rcx
  unsigned int v151; // er8
  unsigned int i; // er9
  char v153; // cl
  __int64 v154; // rax
  unsigned int v156; // [rsp+38h] [rbp-D0h]
  unsigned int v157; // [rsp+38h] [rbp-D0h]
  unsigned int v158; // [rsp+3Ch] [rbp-CCh]
  unsigned int v159; // [rsp+40h] [rbp-C8h]
  unsigned int v160; // [rsp+44h] [rbp-C4h] BYREF
  int *v161; // [rsp+48h] [rbp-C0h]
  int v162; // [rsp+50h] [rbp-B8h]
  int v163; // [rsp+54h] [rbp-B4h] BYREF
  int v164; // [rsp+58h] [rbp-B0h] BYREF
  unsigned int v165; // [rsp+60h] [rbp-A8h] BYREF
  unsigned int v166; // [rsp+64h] [rbp-A4h]
  int *v167; // [rsp+68h] [rbp-A0h]
  fenv_t Env; // [rsp+70h] [rbp-98h] BYREF
  __int64 v169; // [rsp+78h] [rbp-90h]
  int *v170; // [rsp+80h] [rbp-88h]
  _BYTE *v171; // [rsp+88h] [rbp-80h]
  __int64 v172; // [rsp+90h] [rbp-78h]
  unsigned int v173; // [rsp+98h] [rbp-70h] BYREF
  int Destination[115]; // [rsp+9Ch] [rbp-6Ch] BYREF
  unsigned int v175; // [rsp+268h] [rbp+160h] BYREF
  unsigned int v176[115]; // [rsp+26Ch] [rbp+164h] BYREF
  unsigned int v177; // [rsp+438h] [rbp+330h]
  unsigned int Source; // [rsp+43Ch] [rbp+334h] BYREF
  int v179; // [rsp+440h] [rbp+338h]
  unsigned int v180; // [rsp+608h] [rbp+500h]
  int v181[115]; // [rsp+60Ch] [rbp+504h] BYREF

  v171 = a5;
  v172 = a4;
  v163 = a3;
  fegetenv(&Env);
  v9 = 1;
  if ( (Env._Fe_ctl & 0x1F) == 31 )
  {
    LOBYTE(v169) = 0;
  }
  else
  {
    sub_140027C40(&Env);
    LOBYTE(v169) = 1;
  }
  *(_QWORD *)(a4 + 8) = a5;
  v10 = 32;
  if ( a1 < 0 )
    v10 = 45;
  v164 = 0;
  *(_DWORD *)a4 = v10;
  sub_140027B40(&v164, 0i64, 0i64);
  if ( (((unsigned __int64)a1 >> 52) & 0x7FF) != 0 )
  {
    if ( (((unsigned __int64)a1 >> 52) & 0x7FF) != 2047 )
      goto LABEL_28;
    if ( (a1 & 0xFFFFFFFFFFFFFi64) != 0 )
    {
      if ( a1 < 0 && (a1 & 0xFFFFFFFFFFFFFi64) == 0x8000000000000i64 )
        v12 = 4;
      else
        v12 = ((((unsigned __int64)a1 >> 51) & 1) == 0) | 2;
    }
    else
    {
      v12 = 1;
    }
    *(_DWORD *)(a4 + 4) = 1;
    v13 = v12 - 1;
    if ( !v13 )
    {
      if ( !(unsigned int)sub_140018BA0(a5, a6, (__int64)"1#INF") )
      {
        v9 = 0;
        goto LABEL_308;
      }
      goto LABEL_311;
    }
    v14 = v13 - 1;
    if ( v14 )
    {
      v15 = v14 - 1;
      if ( v15 )
      {
        if ( v15 != 1 )
          goto LABEL_28;
        v11 = "1#IND";
      }
      else
      {
        v11 = "1#SNAN";
      }
    }
    else
    {
      v11 = "1#QNAN";
    }
LABEL_22:
    if ( !(unsigned int)sub_140018BA0(a5, a6, (__int64)v11) )
      goto LABEL_308;
LABEL_311:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  if ( (a1 & 0xFFFFFFFFFFFFFi64) == 0 || (v164 & 0x1000000) != 0 )
  {
    *(_DWORD *)(a4 + 4) = 0;
    v11 = (const char *)L"0";
    goto LABEL_22;
  }
LABEL_28:
  v160 = 0;
  v166 = 524319;
  sub_140027B40(&v165, 0i64, 0i64);
  sub_140027B40(&v160, 524319i64, v166);
  v160 = a2 + 1;
  v16 = (((a1 & 0x7FFFFFFFFFFFFFFFui64) >> 52) & 0x7FF) + 2 - ((((a1 & 0x7FFFFFFFFFFFFFFFui64) >> 52) & 0x7FF) != 0);
  log10(COERCE_DOUBLE(a1 & 0x7FFFFFFFFFFFFFFFi64));
  v17 = sub_140027CA0();
  Destination[0] = a1;
  v18 = ((a1 & 0xFFFFFFFFFFFFFi64)
       + (-(__int64)((((a1 & 0x7FFFFFFFFFFFFFFFui64) >> 52) & 0x7FF) != 0) & 0x10000000000000ui64)) >> 32;
  Destination[1] = v18;
  v158 = (((int)v17 - 0x7FFFFFFF) & 0xFFFFFFFE) != 0 ? (int)v17 : 0;
  v19 = ((_DWORD)v18 != 0) + 1;
  v173 = v19;
  if ( v16 < 0x434 )
  {
    if ( v16 != 54 )
    {
      v179 = 0x100000;
      Source = 0;
      v177 = 2;
      if ( (_DWORD)v18 )
      {
        v44 = 0i64;
        while ( *(&Source + v44) == Destination[v44] )
        {
          v44 = (unsigned int)(v44 + 1);
          if ( (_DWORD)v44 == 2 )
          {
            LODWORD(v161) = 0;
            v23 = !_BitScanReverse((unsigned int *)&v45, v18);
            if ( v23 )
              v46 = 0;
            else
              v46 = v45 + 1;
            v26 = v19 + ((unsigned int)(32 - v46) < 2);
            if ( v26 <= 0x73 )
            {
              v47 = v26 - 1;
              if ( v26 )
              {
                while ( 1 )
                {
                  v48 = v47;
                  v49 = v47 - 1;
                  v50 = v47 >= v19 ? 0 : Destination[v47];
                  v51 = (unsigned int)v49 >= v19 ? 0 : Destination[v49];
                  --v47;
                  Destination[v48] = (4 * v50) | (v51 >> 30);
                  if ( (_DWORD)v49 == -1 )
                    break;
                  v19 = v173;
                }
              }
              v173 = v26;
            }
            else
            {
              v177 = 0;
              v173 = 0;
              memcpy_s(Destination, 0x1CCui64, &Source, 0i64);
              v26 = v173;
            }
            v52 = (1078 - v16) >> 5;
            sub_140029E10(&Source, 0i64, 4 * v52);
            *(&Source + v52) = 1 << ((54
                                    - (((a1 & 0x7FFFFFFFFFFFFFFFui64) >> 52)
                                     + 2
                                     - ((((a1 & 0x7FFFFFFFFFFFFFFFui64) >> 52) & 0x7FF) != 0))) & 0x1F);
            goto LABEL_101;
          }
        }
      }
    }
    LODWORD(v161) = 0;
    v23 = !_BitScanReverse((unsigned int *)&v53, *(int *)((char *)Destination + ((_DWORD)v18 != 0 ? 4 : 0)));
    if ( v23 )
      v54 = 0;
    else
      v54 = v53 + 1;
    v26 = v19 + (v54 == 32);
    if ( v26 <= 0x73 )
    {
      v65 = v26 - 1;
      if ( v26 )
      {
        while ( 1 )
        {
          v66 = v65;
          v67 = v65 - 1;
          v68 = v65 >= v19 ? 0 : Destination[v65];
          v69 = (unsigned int)v67 >= v19 ? 0 : Destination[v67];
          --v65;
          Destination[v66] = (2 * v68) | (v69 >> 31);
          if ( (_DWORD)v67 == -1 )
            break;
          v19 = v173;
        }
      }
    }
    else
    {
      v26 = 0;
    }
    v173 = v26;
    v52 = (1077 - v16) >> 5;
    sub_140029E10(&Source, 0i64, 4 * v52);
    *(&Source + v52) = 1 << ((53
                            - (((a1 & 0x7FFFFFFFFFFFFFFFui64) >> 52)
                             + 2
                             - ((((a1 & 0x7FFFFFFFFFFFFFFFui64) >> 52) & 0x7FF) != 0))) & 0x1F);
LABEL_101:
    v33 = 4i64 * (unsigned int)(v52 + 1);
    v175 = v52 + 1;
    v177 = v52 + 1;
  }
  else
  {
    v179 = 0x100000;
    Source = 0;
    v177 = 2;
    if ( (_DWORD)v18 )
    {
      v20 = 0i64;
      while ( *(&Source + v20) == Destination[v20] )
      {
        v20 = (unsigned int)(v20 + 1);
        if ( (_DWORD)v20 == 2 )
        {
          LODWORD(v161) = 0;
          v21 = (v16 - 1074) & 0x1F;
          v22 = (v16 - 1074) >> 5;
          v23 = !_BitScanReverse((unsigned int *)&v24, Destination[(_DWORD)v18 != 0]);
          if ( v23 )
            v25 = 0;
          else
            v25 = v24 + 1;
          if ( v19 + v22 > 0x73 || (v26 = v22 + v19 + (v21 > 32 - v25), v26 > 0x73) )
          {
            v177 = 0;
            v173 = 0;
            memcpy_s(Destination, 0x1CCui64, &Source, 0i64);
            v26 = v173;
          }
          else
          {
            v27 = v26 - 1;
            if ( (_DWORD)v27 != v22 - 1 )
            {
              while ( 1 )
              {
                v28 = (unsigned int)v27 - v22;
                v29 = (unsigned int)(v28 - 1);
                v30 = (unsigned int)v28 >= v19 ? 0 : Destination[v28];
                v31 = (unsigned int)v29 >= v19 ? 0 : Destination[v29];
                Destination[v27] = ((((unsigned int)(1i64 << (32 - ((v16 - 50) & 0x1F))) - 1) & v30) << v21) | ((~((unsigned int)(1i64 << (32 - ((v16 - 50) & 0x1F))) - 1) & v31) >> (32 - v21));
                v27 = (unsigned int)(v27 - 1);
                if ( (_DWORD)v27 == v22 - 1 )
                  break;
                v19 = v173;
              }
              v9 = 1;
            }
            v32 = 0i64;
            if ( v22 )
            {
              do
              {
                Destination[v32] = 0;
                v32 = (unsigned int)(v32 + 1);
              }
              while ( (_DWORD)v32 != v22 );
            }
            v173 = v26;
          }
          Source = 4;
          goto LABEL_53;
        }
      }
    }
    LODWORD(v161) = 0;
    v34 = (v16 - 1075) & 0x1F;
    v35 = (v16 - 1075) >> 5;
    v23 = !_BitScanReverse((unsigned int *)&v36, Destination[(_DWORD)v18 != 0]);
    if ( v23 )
      v37 = 0;
    else
      v37 = v36 + 1;
    if ( v19 + v35 > 0x73 || (v26 = v35 + v19 + (v34 > 32 - v37), v26 > 0x73) )
    {
      v177 = 0;
      v173 = 0;
      memcpy_s(Destination, 0x1CCui64, &Source, 0i64);
      v26 = v173;
    }
    else
    {
      v38 = v26 - 1;
      if ( (_DWORD)v38 != v35 - 1 )
      {
        while ( 1 )
        {
          v39 = (unsigned int)v38 - v35;
          v40 = (unsigned int)(v39 - 1);
          v41 = (unsigned int)v39 >= v19 ? 0 : Destination[v39];
          v42 = (unsigned int)v40 >= v19 ? 0 : Destination[v40];
          Destination[v38] = ((((unsigned int)(1i64 << (32 - ((v16 - 51) & 0x1F))) - 1) & v41) << v34) | ((~((unsigned int)(1i64 << (32 - ((v16 - 51) & 0x1F))) - 1) & v42) >> (32 - v34));
          v38 = (unsigned int)(v38 - 1);
          if ( (_DWORD)v38 == v35 - 1 )
            break;
          v19 = v173;
        }
        v9 = 1;
      }
      v43 = 0i64;
      if ( v35 )
      {
        do
        {
          Destination[v43] = 0;
          v43 = (unsigned int)(v43 + 1);
        }
        while ( (_DWORD)v43 != v35 );
      }
      v173 = v26;
    }
    Source = 2;
LABEL_53:
    v179 = 0;
    v33 = 4i64;
    v177 = 1;
    v175 = 1;
  }
  memcpy_s(v176, 0x1CCui64, &Source, v33);
  v55 = (((int)v17 - 0x7FFFFFFF) & 0xFFFFFFFE) != 0 ? (int)v17 : 0;
  if ( (v158 & 0x80000000) != 0 )
  {
    v97 = -v158;
    LODWORD(v161) = -v158;
    v98 = -v158 / 0xA;
    v159 = v98;
    if ( !v98 )
    {
LABEL_249:
      v128 = v97 % 0xA;
      if ( !v128 )
        goto LABEL_261;
      v129 = dword_1400321D8[v128 - 1];
      if ( !v129 )
        goto LABEL_259;
      if ( v129 == 1 || !v26 )
        goto LABEL_261;
      LODWORD(v130) = 0;
      v131 = 0i64;
      do
      {
        v132 = (unsigned int)v130 + v129 * (unsigned __int64)(unsigned int)Destination[v131];
        Destination[v131] = v132;
        v130 = HIDWORD(v132);
        v131 = (unsigned int)(v131 + 1);
      }
      while ( (_DWORD)v131 != v26 );
      if ( !HIDWORD(v132) )
      {
        v26 = v173;
        goto LABEL_261;
      }
      if ( v173 >= 0x73 )
        goto LABEL_259;
      Destination[v173] = HIDWORD(v132);
      v26 = v173 + 1;
      goto LABEL_260;
    }
    while ( 1 )
    {
      v99 = v98;
      if ( v98 > 0x26 )
        v99 = 38;
      v162 = v99;
      v100 = (unsigned int)(v99 - 1);
      v101 = (unsigned __int8)byte_140032142[4 * v100];
      v102 = (unsigned __int8)byte_140032143[4 * v100];
      v103 = (unsigned int)v100;
      v104 = 4 * v101;
      v177 = v102 + v101;
      sub_140029E10(&Source, 0i64, 4 * v101);
      sub_140029770(
        (char *)&Source + v104,
        (char *)&unk_140031830 + 4 * (unsigned __int16)word_140032140[2 * v103],
        4 * v102);
      v105 = v177;
      if ( v177 > 1 )
      {
        if ( v26 > 1 )
        {
          v115 = v26;
          p_Source = (int *)&Source;
          if ( v177 >= v26 )
            p_Source = Destination;
          if ( v177 < v26 )
            v115 = v177;
          v170 = p_Source;
          v157 = v115;
          v117 = Destination;
          if ( v177 >= v26 )
            v117 = (int *)&Source;
          v167 = v117;
          if ( v177 < v26 )
            v105 = v26;
          v26 = 0;
          v118 = 0i64;
          v180 = 0;
          do
          {
            v119 = (unsigned int)p_Source[v118];
            if ( (_DWORD)v119 )
            {
              LODWORD(v120) = 0;
              v121 = v118;
              if ( v105 )
              {
                while ( v121 != 115 )
                {
                  v122 = v121;
                  if ( v121 == v26 )
                  {
                    v181[v121] = 0;
                    v180 = v121 + 1;
                  }
                  v123 = v121 - (unsigned int)v118;
                  ++v121;
                  v124 = (unsigned int)v181[v122] + (unsigned int)v120 + v119 * (unsigned int)v117[v123];
                  v181[v122] = v124;
                  v26 = v180;
                  v120 = HIDWORD(v124);
                  if ( v121 - (_DWORD)v118 == v105 )
                    break;
                  v117 = v167;
                }
                if ( (_DWORD)v120 )
                {
                  while ( v121 != 115 )
                  {
                    v125 = v121;
                    if ( v121 == v26 )
                    {
                      v181[v121] = 0;
                      v180 = v121 + 1;
                    }
                    ++v121;
                    v126 = (unsigned int)v120 + (unsigned __int64)(unsigned int)v181[v125];
                    v181[v125] = v126;
                    v26 = v180;
                    LODWORD(v120) = HIDWORD(v126);
                    if ( !HIDWORD(v126) )
                      goto LABEL_236;
                  }
LABEL_259:
                  v26 = 0;
LABEL_260:
                  v173 = v26;
                  goto LABEL_261;
                }
LABEL_236:
                v115 = v157;
              }
              if ( v121 == 115 )
                goto LABEL_259;
              p_Source = v170;
              v117 = v167;
            }
            else if ( (_DWORD)v118 == v26 )
            {
              v181[v118] = 0;
              v26 = v118 + 1;
              v180 = v118 + 1;
            }
            v118 = (unsigned int)(v118 + 1);
          }
          while ( (_DWORD)v118 != v115 );
          v127 = 4i64 * v26;
          v173 = v26;
          if ( v127 )
          {
            if ( v127 > 0x1CC )
            {
              sub_140029E10(Destination, 0i64, 460i64);
              *(_DWORD *)sub_140012138() = 34;
              invalid_parameter_noinfo();
            }
            else
            {
              sub_140029770(Destination, v181, v127);
            }
LABEL_244:
            v26 = v173;
          }
          goto LABEL_245;
        }
        v111 = (unsigned int)Destination[0];
        v112 = 4i64 * v177;
        v26 = v177;
        v173 = v177;
        if ( v112 )
        {
          if ( v112 > 0x1CC )
          {
            sub_140029E10(Destination, 0i64, 460i64);
            *(_DWORD *)sub_140012138() = 34;
            invalid_parameter_noinfo();
          }
          else
          {
            sub_140029770(Destination, &Source, v112);
          }
          v26 = v173;
        }
        if ( !(_DWORD)v111 )
        {
LABEL_191:
          v26 = 0;
          goto LABEL_192;
        }
        if ( (_DWORD)v111 == 1 || !v26 )
          goto LABEL_245;
        LODWORD(v106) = 0;
        v113 = 0i64;
        do
        {
          v114 = (unsigned int)v106 + v111 * (unsigned int)Destination[v113];
          Destination[v113] = v114;
          v106 = HIDWORD(v114);
          v113 = (unsigned int)(v113 + 1);
        }
        while ( (_DWORD)v113 != v26 );
      }
      else
      {
        if ( !Source )
          goto LABEL_191;
        if ( Source == 1 || !v26 )
          goto LABEL_245;
        LODWORD(v106) = 0;
        v107 = Source;
        v108 = 0i64;
        do
        {
          v109 = (unsigned int)v106 + v107 * (unsigned int)Destination[v108];
          Destination[v108] = v109;
          v106 = HIDWORD(v109);
          v108 = (unsigned int)(v108 + 1);
        }
        while ( (_DWORD)v108 != v26 );
      }
      if ( !(_DWORD)v106 )
        goto LABEL_244;
      if ( v173 < 0x73 )
      {
        Destination[v173] = v106;
        v26 = v173 + 1;
LABEL_192:
        v173 = v26;
LABEL_245:
        v110 = 1;
        goto LABEL_246;
      }
      v26 = 0;
      v173 = 0;
      v110 = 0;
LABEL_246:
      if ( !v110 )
        goto LABEL_259;
      v23 = v159 == v162;
      v98 = v159 - v162;
      v159 -= v162;
      if ( v23 )
      {
        v97 = (unsigned int)v161;
        goto LABEL_249;
      }
    }
  }
  v56 = v175;
  v57 = v158 / 0xA;
  v156 = v158 / 0xA;
  if ( !(v158 / 0xA) )
    goto LABEL_175;
  do
  {
    v58 = v57;
    if ( v57 > 0x26 )
      v58 = 38;
    v162 = v58;
    v59 = (unsigned int)(v58 - 1);
    v60 = (unsigned __int8)byte_140032142[4 * v59];
    v61 = (unsigned __int8)byte_140032143[4 * v59];
    v62 = (unsigned int)v59;
    v63 = 4 * v60;
    v177 = v61 + v60;
    sub_140029E10(&Source, 0i64, 4 * v60);
    sub_140029770(
      (char *)&Source + v63,
      (char *)&unk_140031830 + 4 * (unsigned __int16)word_140032140[2 * v62],
      4 * v61);
    v64 = v177;
    if ( v177 > 1 )
    {
      if ( v56 > 1 )
      {
        v79 = v56;
        v80 = (int *)&Source;
        if ( v177 >= v56 )
          v80 = (int *)v176;
        if ( v177 < v56 )
          v79 = v177;
        v167 = v80;
        v159 = v79;
        v81 = (int *)v176;
        if ( v177 >= v56 )
          v81 = (int *)&Source;
        v161 = v81;
        if ( v177 < v56 )
          v64 = v56;
        v56 = 0;
        v82 = 0i64;
        v180 = 0;
        do
        {
          v83 = (unsigned int)v80[v82];
          if ( (_DWORD)v83 )
          {
            LODWORD(v84) = 0;
            v85 = v82;
            if ( v64 )
            {
              while ( v85 != 115 )
              {
                v86 = v85;
                if ( v85 == v56 )
                {
                  v181[v85] = 0;
                  v180 = v85 + 1;
                }
                v87 = v85 - (unsigned int)v82;
                ++v85;
                v88 = (unsigned int)v84 + (unsigned int)v181[v86] + v83 * (unsigned int)v81[v87];
                v181[v86] = v88;
                v56 = v180;
                v84 = HIDWORD(v88);
                if ( v85 - (_DWORD)v82 == v64 )
                  break;
                v81 = v161;
              }
              if ( (_DWORD)v84 )
              {
                while ( v85 != 115 )
                {
                  v89 = v85;
                  if ( v85 == v56 )
                  {
                    v181[v85] = 0;
                    v180 = v85 + 1;
                  }
                  ++v85;
                  v90 = (unsigned int)v84 + (unsigned __int64)(unsigned int)v181[v89];
                  v181[v89] = v90;
                  v56 = v180;
                  LODWORD(v84) = HIDWORD(v90);
                  if ( !HIDWORD(v90) )
                    goto LABEL_162;
                }
                goto LABEL_184;
              }
LABEL_162:
              v79 = v159;
            }
            if ( v85 == 115 )
              goto LABEL_184;
            v80 = v167;
            v81 = v161;
          }
          else if ( (_DWORD)v82 == v56 )
          {
            v181[v82] = 0;
            v56 = v82 + 1;
            v180 = v82 + 1;
          }
          v82 = (unsigned int)(v82 + 1);
        }
        while ( (_DWORD)v82 != v79 );
        v91 = 4i64 * v56;
        v175 = v56;
        if ( !v91 )
          goto LABEL_171;
        if ( v91 > 0x1CC )
        {
          sub_140029E10(v176, 0i64, 460i64);
          *(_DWORD *)sub_140012138() = 34;
          invalid_parameter_noinfo();
        }
        else
        {
          sub_140029770(v176, v181, v91);
        }
LABEL_170:
        v56 = v175;
        goto LABEL_171;
      }
      v75 = v176[0];
      v76 = 4i64 * v177;
      v56 = v177;
      v175 = v177;
      if ( v76 )
      {
        if ( v76 > 0x1CC )
        {
          sub_140029E10(v176, 0i64, 460i64);
          *(_DWORD *)sub_140012138() = 34;
          invalid_parameter_noinfo();
        }
        else
        {
          sub_140029770(v176, &Source, v76);
        }
        v56 = v175;
      }
      if ( !(_DWORD)v75 )
      {
LABEL_108:
        v56 = 0;
        goto LABEL_109;
      }
      if ( (_DWORD)v75 == 1 || !v56 )
        goto LABEL_171;
      LODWORD(v70) = 0;
      v77 = 0i64;
      do
      {
        v78 = (unsigned int)v70 + v75 * v176[v77];
        v176[v77] = v78;
        v70 = HIDWORD(v78);
        v77 = (unsigned int)(v77 + 1);
      }
      while ( (_DWORD)v77 != v56 );
    }
    else
    {
      if ( !Source )
        goto LABEL_108;
      if ( Source == 1 || !v56 )
        goto LABEL_171;
      LODWORD(v70) = 0;
      v71 = Source;
      v72 = 0i64;
      do
      {
        v73 = (unsigned int)v70 + v71 * v176[v72];
        v176[v72] = v73;
        v70 = HIDWORD(v73);
        v72 = (unsigned int)(v72 + 1);
      }
      while ( (_DWORD)v72 != v56 );
    }
    if ( !(_DWORD)v70 )
      goto LABEL_170;
    if ( v175 >= 0x73 )
    {
      v56 = 0;
      v175 = 0;
      v74 = 0;
      goto LABEL_172;
    }
    v176[v175] = v70;
    v56 = v175 + 1;
LABEL_109:
    v175 = v56;
LABEL_171:
    v74 = 1;
LABEL_172:
    if ( !v74 )
      goto LABEL_184;
    v23 = v156 == v162;
    v57 = v156 - v162;
    v156 -= v162;
  }
  while ( !v23 );
  v55 = (((int)v17 - 0x7FFFFFFF) & 0xFFFFFFFE) != 0 ? (int)v17 : 0;
LABEL_175:
  v92 = v55 % 0xA;
  if ( v92 )
  {
    v93 = dword_1400321D8[v92 - 1];
    if ( !v93 )
      goto LABEL_184;
    if ( v93 != 1 && v56 )
    {
      LODWORD(v94) = 0;
      v95 = 0i64;
      do
      {
        v96 = (unsigned int)v94 + v93 * (unsigned __int64)v176[v95];
        v176[v95] = v96;
        v94 = HIDWORD(v96);
        v95 = (unsigned int)(v95 + 1);
      }
      while ( (_DWORD)v95 != v56 );
      if ( HIDWORD(v96) )
      {
        if ( v175 < 0x73 )
        {
          v176[v175] = HIDWORD(v96);
          v56 = v175 + 1;
          goto LABEL_185;
        }
LABEL_184:
        v56 = 0;
LABEL_185:
        v175 = v56;
        goto LABEL_262;
      }
LABEL_261:
      v56 = v175;
    }
  }
LABEL_262:
  v133 = v171;
  v134 = v171;
  if ( v26 )
  {
    LODWORD(v135) = 0;
    v136 = 0i64;
    do
    {
      v137 = (unsigned int)v135 + 10i64 * (unsigned int)Destination[v136];
      Destination[v136] = v137;
      v136 = (unsigned int)(v136 + 1);
      v135 = HIDWORD(v137);
    }
    while ( (_DWORD)v136 != v26 );
    if ( (_DWORD)v135 )
    {
      if ( v173 >= 0x73 )
        v173 = 0;
      else
        Destination[v173++] = v135;
    }
  }
  v138 = sub_140015270((char *)&v173, &v175);
  v139 = (((int)v17 - 0x7FFFFFFF) & 0xFFFFFFFE) != 0 ? (int)v17 : 0;
  if ( v138 == 10 )
  {
    v139 = v158 + 1;
    *v133 = 49;
    v134 = v133 + 1;
    if ( v56 )
    {
      LODWORD(v140) = 0;
      v141 = 0i64;
      do
      {
        v142 = (unsigned int)v140 + 10i64 * v176[v141];
        v176[v141] = v142;
        v141 = (unsigned int)(v141 + 1);
        v140 = HIDWORD(v142);
      }
      while ( (_DWORD)v141 != v56 );
      if ( (_DWORD)v140 )
      {
        if ( v175 >= 0x73 )
          v175 = 0;
        else
          v176[v175++] = v140;
      }
    }
  }
  else if ( v138 )
  {
    v134 = v133 + 1;
    *v133 = v138 + 48;
  }
  else
  {
    v139 = v158 - 1;
  }
  *(_DWORD *)(v172 + 4) = v139;
  v143 = v160;
  if ( v139 >= 0 && v160 <= 0x7FFFFFFF && !v163 )
    v143 = v139 + v160;
  v144 = v143;
  if ( a6 - 1 < (unsigned __int64)v143 )
    v144 = a6 - 1;
  v145 = &v133[v144];
  v146 = 0;
  if ( v134 == v145 )
  {
LABEL_303:
    v147 = v173;
  }
  else
  {
    while ( 1 )
    {
      v147 = v173;
      if ( !v173 )
        break;
      LODWORD(v148) = 0;
      v149 = 0i64;
      do
      {
        v150 = (unsigned int)v148 + 1000000000i64 * (unsigned int)Destination[v149];
        Destination[v149] = v150;
        v148 = HIDWORD(v150);
        v149 = (unsigned int)(v149 + 1);
      }
      while ( (_DWORD)v149 != v147 );
      if ( HIDWORD(v150) )
      {
        if ( v173 >= 0x73 )
          v173 = 0;
        else
          Destination[v173++] = HIDWORD(v150);
      }
      v151 = sub_140015270((char *)&v173, &v175);
      for ( i = 8; i != -1; --i )
      {
        v153 = v151 % 0xA + 48;
        v151 /= 0xAu;
        if ( (int)v145 - (int)v134 > i )
        {
          v134[i] = v153;
        }
        else if ( v153 != 48 )
        {
          v146 = 1;
        }
      }
      v154 = v145 - v134;
      if ( v145 - v134 > 9 )
        v154 = 9i64;
      v134 += v154;
      if ( v134 == v145 )
        goto LABEL_303;
    }
  }
  *v134 = 0;
  if ( v147 || v146 )
    v9 = 0;
  v163 = 0;
  sub_140027B40(&v163, v165, v166);
LABEL_308:
  if ( (_BYTE)v169 )
    sub_140027BD0(&Env);
  return v9;
}


// --- Function: sub_1400262EC ---
__int64 __fastcall sub_1400262EC(_BYTE *a1, unsigned int a2, _QWORD *a3, __int64 a4, __int64 a5, int a6)
{
  __int64 v8; // r9
  char v9; // cl
  __int64 v10; // r11
  char v11; // al

  if ( !a1 )
    goto LABEL_2;
  if ( !a2 )
  {
    *a1 = 0;
LABEL_2:
    *a3 = 0i64;
    return 1i64;
  }
  if ( (a2 & 0xFFFFFF80) == 0 )
  {
    *a1 = a2;
    return 1i64;
  }
  if ( (a2 & 0xFFFFF800) == 0 )
  {
    v8 = 1i64;
    v9 = -64;
    goto LABEL_16;
  }
  if ( (a2 & 0xFFFF0000) == 0 )
  {
    if ( a2 - 55296 > 0x7FF )
    {
      v8 = 2i64;
      v9 = -32;
      goto LABEL_16;
    }
    return sub_140026398(a3, a4, a3, a4, a5, a6);
  }
  if ( (a2 & 0xFFE00000) != 0 || a2 > 0x10FFFF )
    return sub_140026398(a3, a4, a3, a4, a5, a6);
  v8 = 3i64;
  v9 = -16;
LABEL_16:
  v10 = v8;
  do
  {
    v11 = a2;
    a2 >>= 6;
    a1[v10--] = v11 & 0x3F | 0x80;
  }
  while ( v10 );
  *a1 = a2 | v9;
  return sub_140026390(v8 + 1, a3);
}


// --- Function: sub_140026390 ---
__int64 __fastcall sub_140026390(__int64 a1, _QWORD *a2)
{
  *a2 = 0i64;
  return a1;
}


// --- Function: sub_140026398 ---
__int64 __fastcall sub_140026398(_QWORD *a1, __int64 a2)
{
  __int64 result; // rax

  *a1 = 0i64;
  result = -1i64;
  *(_BYTE *)(a2 + 48) = 1;
  *(_DWORD *)(a2 + 44) = 42;
  return result;
}


// --- Function: GetStringTypeW ---
// attributes: thunk
BOOL __stdcall GetStringTypeW(DWORD dwInfoType, LPCWCH lpSrcStr, int cchSrc, LPWORD lpCharType)
{
  return __imp_GetStringTypeW(dwInfoType, lpSrcStr, cchSrc, lpCharType);
}


// --- Function: sub_140026414 ---
__int64 __fastcall sub_140026414(__int64 a1, unsigned __int16 **a2, unsigned __int64 a3, __int64 a4, __int64 a5)
{
  __int64 v5; // rax
  __int64 v6; // rsi
  unsigned __int16 *v7; // rdi
  __int64 v11; // rbx
  unsigned __int16 *v12; // rbp
  char *v13; // r13
  unsigned __int64 v14; // rax
  unsigned __int64 v15; // rsi
  __int64 result; // rax
  __int64 v17; // rbx
  __int64 v18; // [rsp+28h] [rbp-50h]
  char v19[8]; // [rsp+30h] [rbp-48h] BYREF

  v5 = a5;
  v6 = a4;
  v7 = *a2;
  v18 = a4;
  if ( a1 )
  {
    v11 = a1;
    v12 = v7;
    while ( 1 )
    {
      v13 = v19;
      if ( a3 >= 4 )
        v13 = (char *)v11;
      v14 = sub_14001B600(v13, *v7, v6, v5);
      v15 = v14;
      if ( v14 == -1i64 )
        break;
      if ( v13 != (char *)v11 )
      {
        if ( a3 < v14 )
          goto LABEL_15;
        sub_140029770(v11, v13, v14);
      }
      if ( v15 )
      {
        if ( !*(_BYTE *)(v15 + v11 - 1) )
        {
          v12 = 0i64;
          v11 = v15 + v11 - 1;
LABEL_15:
          *a2 = v12;
          return v11 - a1;
        }
        v12 = ++v7;
      }
      else
      {
        ++v7;
      }
      v5 = a5;
      a3 -= v15;
      v11 += v15;
      v6 = v18;
    }
    *a2 = v12;
    return -1i64;
  }
  else
  {
    v17 = 0i64;
    result = sub_14001B600(v19, *v7, a4, a5);
    if ( result != -1 )
    {
      while ( !result || v19[result - 1] )
      {
        ++v7;
        v17 += result;
        result = sub_14001B600(v19, *v7, v6, a5);
        if ( result == -1 )
          return result;
      }
      return v17 + result - 1;
    }
  }
  return result;
}


// --- Function: sub_140026568 ---
__int64 __fastcall sub_140026568(unsigned __int16 a1)
{
  unsigned __int16 Buffer; // [rsp+30h] [rbp+8h] BYREF
  DWORD NumberOfCharsWritten; // [rsp+38h] [rbp+10h] BYREF

  Buffer = a1;
  if ( (unsigned int)_dcrt_lowio_ensure_console_output_initialized()
    && (NumberOfCharsWritten = 0, (unsigned int)unknown_libname_32(&Buffer, 1u, &NumberOfCharsWritten)) )
  {
    return Buffer;
  }
  else
  {
    return 0xFFFFi64;
  }
}


// --- Function: sub_1400265B0 ---
__int64 __fastcall sub_1400265B0(_BYTE *a1, __int64 a2, __int64 a3, __int64 a4)
{
  __int64 v5; // rbx
  _BYTE *v6; // r11
  __int64 v8; // r10
  __int64 v9; // r8
  char v10; // al
  char v11; // al
  __int64 v12; // r9
  __int64 v13; // rax

  v5 = a2;
  v6 = a1;
  if ( a4 )
  {
    if ( !a1 )
      goto LABEL_11;
  }
  else if ( !a1 )
  {
    if ( !a2 )
      return 0i64;
    goto LABEL_11;
  }
  if ( a2 )
  {
    if ( !a4 )
    {
      *a1 = 0;
      return 0i64;
    }
    if ( a3 )
    {
      v8 = a3 - (_QWORD)a1;
      v9 = a4;
      if ( a4 == -1 )
      {
        while ( 1 )
        {
          v10 = a1[v8];
          *a1++ = v10;
          if ( !v10 )
            break;
          if ( !--a2 )
            goto LABEL_23;
        }
      }
      else
      {
        while ( 1 )
        {
          v11 = a1[v8];
          v12 = v9;
          *a1++ = v11;
          if ( !v11 )
            break;
          if ( --a2 )
          {
            if ( --v9 )
              continue;
          }
          v13 = v12 - 1;
          if ( !a2 )
            v13 = v12;
          if ( !v13 )
            *a1 = 0;
LABEL_23:
          if ( !a2 )
          {
            if ( a4 == -1 )
            {
              v6[v5 - 1] = 0;
              return 80i64;
            }
            else
            {
              *v6 = 0;
              *(_DWORD *)sub_140012138() = 34;
              invalid_parameter_noinfo();
              return 34i64;
            }
          }
          return 0i64;
        }
      }
      return 0i64;
    }
    *a1 = 0;
  }
LABEL_11:
  *(_DWORD *)sub_140012138() = 22;
  invalid_parameter_noinfo();
  return 22i64;
}


// --- Function: sub_1400266F0 ---
__int64 sub_1400266F0()
{
  unsigned int v0; // er9
  __int16 v1; // ax
  int v2; // er8
  int v3; // eax
  int v4; // ecx
  unsigned int v5; // edx

  v0 = _mm_getcsr();
  v1 = v0 & 0x8040;
  if ( (v0 & 0x8040) == 0x8000 )
  {
    v2 = 3072;
  }
  else if ( v1 == 64 )
  {
    v2 = 2048;
  }
  else
  {
    v2 = 0;
    if ( v1 == -32704 )
      v2 = 1024;
  }
  v3 = v0 & 0x6000;
  if ( (v0 & 0x6000) != 0 )
  {
    if ( v3 == 0x2000 )
    {
      v4 = 256;
    }
    else if ( v3 == 0x4000 )
    {
      v4 = 512;
    }
    else
    {
      v4 = 768;
      if ( v3 != 24576 )
        v4 = 0;
    }
  }
  else
  {
    v4 = 0;
  }
  v5 = v4 | v2 | ((v0 & 0x180 | ((v0 & 0x200 | ((v0 & 0x400 | ((v0 & 0x800 | (v0 >> 2) & 0x400) >> 2)) >> 2)) >> 3)) >> 3);
  return v5 | (((4 * v5) | v5 & 0xFFFFFF00) << 22);
}


// --- Function: sub_1400267D0 ---
__int64 sub_1400267D0()
{
  unsigned int v0; // er8
  char v2; // [rsp+8h] [rbp+8h]

  v2 = _mm_getcsr();
  v0 = (16 * (v2 & 1)) | (2 * (v2 & 4 | (8 * (v2 & 2)))) | ((v2 & 8 | ((v2 & 0x10 | ((unsigned __int8)(v2 & 0x3F) >> 2) & 8u) >> 2)) >> 1);
  return v0 | (v0 << 24);
}


// --- Function: sub_140026830 ---
__int64 __fastcall sub_140026830(unsigned int a1)
{
  int v2; // edx
  int v3; // ecx
  int v4; // edx
  __int16 v5; // di
  __int16 v6; // r11
  __int16 v7; // r9
  __int16 v8; // bx
  __int16 v9; // r10
  int v10; // eax
  __int16 v11; // r8
  __int16 v12; // cx
  __int16 v13; // cx
  __int16 v14; // cx
  __int16 v15; // cx
  __int16 v16; // ax
  __int16 v17; // cx
  int v18; // ecx
  int v19; // et0
  __int64 result; // rax

  v2 = HIBYTE(a1) & 0x3F;
  v3 = a1 & 0xC00;
  v4 = (a1 >> 22) & 0x300 | v2;
  v5 = 1024;
  v6 = 2048;
  switch ( v3 )
  {
    case 1024:
      v7 = -32704;
      break;
    case 2048:
      v7 = 64;
      break;
    case 3072:
      v7 = 0x8000;
      break;
    default:
      v7 = 0;
      break;
  }
  v8 = 256;
  v9 = 512;
  v10 = v4 & 0x300;
  if ( (v4 & 0x300) != 0 )
  {
    switch ( v10 )
    {
      case 256:
        v11 = 0x2000;
        goto LABEL_16;
      case 512:
        v11 = 0x4000;
        goto LABEL_16;
      case 768:
        v11 = 24576;
        goto LABEL_16;
    }
  }
  v11 = 0;
LABEL_16:
  if ( (v4 & 1) != 0 )
    v12 = 4096;
  else
    v12 = 0;
  if ( (v4 & 2) == 0 )
    v6 = 0;
  v13 = v6 | v12;
  if ( (v4 & 4) == 0 )
    v5 = 0;
  v14 = v5 | v13;
  if ( (v4 & 8) == 0 )
    v9 = 0;
  v15 = v9 | v14;
  if ( (v4 & 0x10) != 0 )
    v16 = 128;
  else
    v16 = 0;
  v17 = v16 | v15;
  if ( (v4 & 0x20) == 0 )
    v8 = 0;
  v18 = ((unsigned __int16)v7 | (unsigned __int16)(v8 | v17 | v11)) & 0xFFC0;
  v19 = _mm_getcsr();
  result = v18 | v19 & 0xFFFF003F;
  _mm_setcsr(v18 | v19 & 0xFFFF003F);
  return result;
}


// --- Function: sub_140026960 ---
__int64 __fastcall sub_140026960(int a1)
{
  int v1; // ecx
  int v2; // et0
  __int64 result; // rax

  v1 = ((a1 & 0x20000000) != 0 ? 2 : 0) | ((a1 & 0x10000000) != 0) | ((a1 & 0x8000000) != 0 ? 4 : 0) | ((a1 & 0x4000000) != 0 ? 8 : 0) | ((a1 & 0x2000000) != 0 ? 0x10 : 0) | ((a1 & 0x1000000) != 0 ? 0x20 : 0);
  v2 = _mm_getcsr();
  result = v1 | v2 & 0xFFFFFFC0;
  _mm_setcsr(v1 | v2 & 0xFFFFFFC0);
  return result;
}


// --- Function: sub_1400269D4 ---
__int64 __fastcall sub_1400269D4(unsigned __int16 a1, struct __crt_locale_pointers *a2)
{
  __int64 result; // rax
  __int64 v3; // rcx
  unsigned __int16 v4; // dx
  int v5; // eax
  __int64 v6; // [rsp+30h] [rbp-20h] BYREF
  __int64 v7; // [rsp+38h] [rbp-18h]
  char v8; // [rsp+48h] [rbp-8h]
  unsigned __int16 v9; // [rsp+60h] [rbp+10h] BYREF
  unsigned __int16 v10; // [rsp+70h] [rbp+20h] BYREF

  v9 = a1;
  result = 0xFFFFi64;
  if ( a1 == 0xFFFF )
    return result;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&v6, a2);
  if ( *(_DWORD *)(v7 + 12) != 65001 )
  {
    v4 = v9;
    if ( v9 < 0x100u )
    {
      if ( (*((_BYTE *)&unk_140031620 + 2 * (unsigned __int8)v9 + 2) & 1) == 0 )
      {
        v4 = (unsigned __int8)v9;
        goto LABEL_15;
      }
      v3 = (unsigned __int8)v9;
      goto LABEL_10;
    }
    if ( !*(_QWORD *)(v7 + 312) )
      goto LABEL_15;
LABEL_13:
    v10 = 0;
    v5 = _acrt_LCMapStringW(*(_QWORD *)(v7 + 312), 256, (unsigned int)&v9, 1, (__int64)&v10, 1);
    v4 = v9;
    if ( v5 )
      v4 = v10;
    goto LABEL_15;
  }
  if ( v9 >= 0x80u )
    goto LABEL_13;
  if ( (*((_BYTE *)&unk_140031620 + 2 * (unsigned __int8)v9 + 2) & 1) != 0 )
  {
    v3 = (unsigned __int8)v9;
LABEL_10:
    v4 = *(unsigned __int8 *)(*(_QWORD *)(v7 + 272) + v3);
    goto LABEL_15;
  }
  v4 = (unsigned __int8)v9;
LABEL_15:
  if ( v8 )
    *(_DWORD *)(v6 + 936) &= ~2u;
  return v4;
}


// --- Function: sub_140026AD0 ---
void __fastcall sub_140026AD0(
        unsigned __int64 a1,
        unsigned __int64 a2,
        unsigned __int64 a3,
        __int64 (__fastcall *a4)(unsigned __int64, unsigned __int64))
{
  unsigned __int64 v7; // r13
  unsigned __int64 v8; // r15
  __int64 v9; // rcx
  unsigned __int64 v10; // rbx
  unsigned __int64 v11; // rbx
  unsigned __int64 i; // rdi
  int v13; // eax
  unsigned __int64 v14; // rcx
  unsigned __int64 v15; // r8
  _BYTE *v16; // rdx
  unsigned __int64 v17; // rbx
  char v18; // cl
  unsigned __int64 v19; // rbx
  unsigned __int64 v20; // rdi
  _BYTE *v21; // r8
  unsigned __int64 v22; // r9
  char v23; // cl
  unsigned __int64 v24; // r8
  _BYTE *v25; // rdx
  unsigned __int64 v26; // r9
  char v27; // cl
  unsigned __int64 v28; // r8
  _BYTE *v29; // rdx
  unsigned __int64 v30; // r9
  char v31; // cl
  unsigned __int64 v32; // rbx
  _BYTE *v33; // rsi
  unsigned __int64 v34; // rbp
  _BYTE *v35; // rdx
  unsigned __int64 v36; // r9
  char v37; // cl
  unsigned __int64 v38; // rax
  __int64 v39; // [rsp+20h] [rbp-448h]
  __int64 v40[62]; // [rsp+30h] [rbp-438h] BYREF
  __int64 v41[62]; // [rsp+220h] [rbp-248h] BYREF

  v7 = a1;
  if ( (a1 || !a2) && a3 && a4 )
  {
    sub_1400284D4(a4);
    sub_140029E10(v40, 0i64, 496i64);
    sub_140029E10(v41, 0i64, 496i64);
    if ( a2 >= 2 )
    {
      v8 = v7 + a3 * (a2 - 1);
      v9 = 0i64;
      v39 = 0i64;
      while ( 1 )
      {
        while ( 1 )
        {
          v10 = (v8 - v7) / a3 + 1;
          if ( v10 <= 8 )
          {
            if ( v8 > v7 )
            {
              do
              {
                v11 = v7;
                for ( i = a3 + v7; i <= v8; v11 = v14 )
                {
                  v13 = a4(i, v11);
                  v14 = i;
                  if ( v13 <= 0 )
                    v14 = v11;
                  i += a3;
                }
                v15 = a3;
                v16 = (_BYTE *)v8;
                if ( v11 != v8 )
                {
                  v17 = v11 - v8;
                  do
                  {
                    v18 = v16[v17];
                    v16[v17] = *v16;
                    *v16++ = v18;
                    --v15;
                  }
                  while ( v15 );
                }
                v8 -= a3;
              }
              while ( v8 > v7 );
              v9 = v39;
            }
            goto LABEL_19;
          }
          v19 = a3 * (v10 >> 1);
          v20 = v19 + v7;
          if ( (int)a4(v7, v19 + v7) > 0 )
          {
            v22 = a3;
            v21 = (_BYTE *)(v19 + v7);
            if ( v7 != v20 )
            {
              do
              {
                v23 = v21[-v19];
                v21[-v19] = *v21;
                *v21++ = v23;
                --v22;
              }
              while ( v22 );
            }
          }
          if ( ((int (__fastcall *)(unsigned __int64, unsigned __int64, _BYTE *, unsigned __int64))a4)(v7, v8, v21, v22) > 0 )
          {
            v24 = a3;
            v25 = (_BYTE *)v8;
            if ( v7 != v8 )
            {
              v26 = v7 - v8;
              do
              {
                v27 = v25[v26];
                v25[v26] = *v25;
                *v25++ = v27;
                --v24;
              }
              while ( v24 );
            }
          }
          if ( ((int (__fastcall *)(unsigned __int64, unsigned __int64, unsigned __int64))a4)(v19 + v7, v8, v24) > 0 )
          {
            v28 = a3;
            v29 = (_BYTE *)v8;
            if ( v20 != v8 )
            {
              v30 = v20 - v8;
              do
              {
                v31 = v29[v30];
                v29[v30] = *v29;
                *v29++ = v31;
                --v28;
              }
              while ( v28 );
            }
          }
          v32 = v7;
          v33 = (_BYTE *)v8;
          while ( 1 )
          {
            if ( v20 > v32 )
            {
              while ( 1 )
              {
                v32 += a3;
                if ( v32 >= v20 )
                  break;
                if ( ((int (__fastcall *)(unsigned __int64, unsigned __int64, unsigned __int64))a4)(v32, v20, v28) > 0 )
                  goto LABEL_39;
              }
            }
            do
              v32 += a3;
            while ( v32 <= v8
                 && ((int (__fastcall *)(unsigned __int64, unsigned __int64, unsigned __int64))a4)(v32, v20, v28) <= 0 );
            do
            {
LABEL_39:
              v34 = (unsigned __int64)v33;
              v33 -= a3;
            }
            while ( (unsigned __int64)v33 > v20 && (int)a4((unsigned __int64)v33, v20) > 0 );
            if ( (unsigned __int64)v33 < v32 )
              break;
            v28 = a3;
            v35 = v33;
            if ( v33 != (_BYTE *)v32 )
            {
              v36 = v32 - (_QWORD)v33;
              do
              {
                v37 = v35[v36];
                v35[v36] = *v35;
                *v35++ = v37;
                --v28;
              }
              while ( v28 );
            }
            v38 = v32;
            if ( (_BYTE *)v20 != v33 )
              v38 = v20;
            v20 = v38;
          }
          if ( v20 < v34 )
          {
            while ( 1 )
            {
              v34 -= a3;
              if ( v34 <= v20 )
                break;
              if ( (unsigned int)a4(v34, v20) )
                goto LABEL_54;
            }
          }
          do
            v34 -= a3;
          while ( v34 > v7 && !(unsigned int)a4(v34, v20) );
LABEL_54:
          v9 = v39;
          if ( (__int64)(v34 - v7) >= (__int64)(v8 - v32) )
            break;
          if ( v32 < v8 )
          {
            v40[v39] = v32;
            v41[v39] = v8;
            v9 = ++v39;
          }
          if ( v7 >= v34 )
          {
LABEL_19:
            v39 = --v9;
            if ( v9 < 0 )
              return;
            v7 = v40[v9];
            v8 = v41[v9];
          }
          else
          {
            v8 = v34;
          }
        }
        if ( v7 < v34 )
        {
          v40[v39] = v7;
          v41[v39] = v34;
          v9 = ++v39;
        }
        if ( v32 >= v8 )
          goto LABEL_19;
        v7 = v32;
      }
    }
  }
  else
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
  }
}


// --- Function: sub_140026E70 ---
_BYTE *__fastcall sub_140026E70(_BYTE *a1, unsigned __int8 *a2)
{
  unsigned __int8 v2; // al
  _BYTE *v3; // r8
  unsigned __int8 v4; // cl
  __int128 v6[2]; // [rsp+0h] [rbp-38h] BYREF

  v2 = *a2;
  v3 = a1;
  memset(v6, 0, sizeof(v6));
  for ( ; v2; ++a2 )
  {
    _bittestandset((signed __int32 *)v6, v2);
    v2 = a2[1];
  }
  v4 = *a1;
  if ( !*v3 )
    return 0i64;
  while ( ((*((_BYTE *)v6 + ((unsigned __int64)v4 >> 3)) >> (v4 & 7)) & 1) == 0 )
  {
    v4 = *++v3;
    if ( !v4 )
      return 0i64;
  }
  return v3;
}


// --- Function: sub_140026F10 ---
char *__fastcall sub_140026F10(char *a1, unsigned __int8 *a2)
{
  __int64 v2; // r10
  const __m128i *v3; // rbx
  int v4; // edi
  char *v6; // r8
  __m128 v7; // xmm1
  unsigned int v8; // eax
  unsigned int v9; // edx
  __m128 v10; // xmm2
  unsigned int v11; // eax
  unsigned int v13; // ecx
  char v14; // al
  __m128i v15; // xmm0
  __m128i v16; // xmm0

  v2 = (unsigned __int8)a2 & 0xF;
  v3 = (const __m128i *)&a2[-v2];
  v4 = 0;
  v6 = a1;
  v7 = (__m128)_mm_loadu_si128((const __m128i *)&a2[-v2]);
  switch ( (unsigned __int8)a2 & 0xF )
  {
    case 1:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 1);
      break;
    case 2:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 2);
      break;
    case 3:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 3);
      break;
    case 4:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 4);
      break;
    case 5:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 5);
      break;
    case 6:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 6);
      break;
    case 7:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 7);
      break;
    case 8:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 8);
      break;
    case 9:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 9);
      break;
    case 0xA:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 10);
      break;
    case 0xB:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 11);
      break;
    case 0xC:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 12);
      break;
    case 0xD:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 13);
      break;
    case 0xE:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 14);
      break;
    case 0xF:
      v7 = (__m128)_mm_srli_si128((__m128i)v7, 15);
      break;
    default:
      break;
  }
  v8 = _mm_movemask_epi8(_mm_cmpeq_epi8((__m128i)0i64, (__m128i)v7));
  if ( v8 )
  {
    _BitScanForward(&v9, v8);
    if ( v2 )
      LOBYTE(v4) = v9 < (unsigned __int64)(16 - v2);
    else
      v4 = 1;
    if ( 15 - v9 <= 0xF )
    {
      switch ( 15 - v9 )
      {
        case 0u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 1), 1);
          break;
        case 1u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 2), 2);
          break;
        case 2u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 3), 3);
          break;
        case 3u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 4), 4);
          break;
        case 4u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 5), 5);
          break;
        case 5u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 6), 6);
          break;
        case 6u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 7), 7);
          break;
        case 7u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 8), 8);
          break;
        case 8u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 9), 9);
          break;
        case 9u:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 10), 10);
          break;
        case 0xAu:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 11), 11);
          break;
        case 0xBu:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 12), 12);
          break;
        case 0xCu:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 13), 13);
          break;
        case 0xDu:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 14), 14);
          break;
        case 0xEu:
          v7 = (__m128)_mm_srli_si128(_mm_slli_si128((__m128i)v7, 15), 15);
          break;
        case 0xFu:
          v7 = 0i64;
          break;
      }
    }
    if ( !v4 )
      goto LABEL_40;
  }
  else
  {
    if ( ((unsigned __int8)a2 & 0xF) != 0 )
    {
LABEL_40:
      v10 = (__m128)_mm_loadu_si128(v3 + 1);
      v11 = _mm_movemask_epi8(_mm_cmpeq_epi8((__m128i)v10, (__m128i)0i64));
      if ( !v11 )
        return sub_140026E70(v6, a2);
      _BitScanForward(&v13, v11);
      if ( (unsigned __int64)v13 - v2 < 0xFFFFFFFFFFFFFFF0ui64 && v13 - v2 != 0 )
        return sub_140026E70(v6, a2);
      switch ( 15 - v13 )
      {
        case 0u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 1);
          break;
        case 1u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 2);
          break;
        case 2u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 3);
          break;
        case 3u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 4);
          break;
        case 4u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 5);
          break;
        case 5u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 6);
          break;
        case 6u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 7);
          break;
        case 7u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 8);
          break;
        case 8u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 9);
          break;
        case 9u:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 10);
          break;
        case 0xAu:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 11);
          break;
        case 0xBu:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 12);
          break;
        case 0xCu:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 13);
          break;
        case 0xDu:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 14);
          break;
        case 0xEu:
          v10 = (__m128)_mm_slli_si128((__m128i)v10, 15);
          break;
        case 0xFu:
          v10 = 0i64;
          break;
        default:
          break;
      }
      v7 = _mm_or_ps(v7, v10);
      goto LABEL_64;
    }
    if ( v3->m128i_i8[1] )
      return sub_140026E70(a1, a2);
  }
LABEL_64:
  v14 = *v6;
  if ( !*v6 )
    return 0i64;
  while ( 1 )
  {
    v15 = _mm_cvtsi32_si128(v14);
    v16 = _mm_unpacklo_epi8(v15, v15);
    if ( _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_shuffle_epi32(_mm_unpacklo_epi8(v16, v16), 0), (__m128i)v7)) )
      break;
    v14 = *++v6;
    if ( !v14 )
      return 0i64;
  }
  return v6;
}


// --- Function: sub_140027364 ---
__int64 sub_140027364()
{
  return (unsigned __int8)_acrt_initialize_multibyte() ^ 1u;
}


// --- Function: sub_140027380 ---
__int64 __fastcall sub_140027380(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  __int64 v7; // rax
  int v8; // ecx
  char v9; // cl
  unsigned int v10; // ebx
  unsigned int v11; // eax
  int v12; // eax
  __int64 v13; // [rsp+40h] [rbp-20h]
  struct __crt_locale_pointers v14; // [rsp+48h] [rbp-18h] BYREF
  char v15; // [rsp+58h] [rbp-8h]

  if ( !dword_1400417F8 )
    return sub_140028530();
  v15 = 0;
  v13 = sub_140019FF4();
  v14.locinfo = *(struct __crt_locale_data **)(v13 + 144);
  v14.mbcinfo = *(struct __crt_multibyte_data **)(v13 + 136);
  sub_14001A210(v13, (__int64 *)&v14);
  sub_14001A27C(v13, (__int64 *)&v14.mbcinfo);
  v7 = v13;
  v8 = *(_DWORD *)(v13 + 936);
  if ( (v8 & 2) != 0 )
  {
    v9 = v15;
  }
  else
  {
    *(_DWORD *)(v13 + 936) = v8 | 2;
    v9 = 1;
    v7 = v13;
    v15 = 1;
  }
  if ( a3 )
  {
    if ( !a1 || !a2 )
    {
      *(_DWORD *)sub_140012138() = 22;
      invalid_parameter_noinfo();
      if ( v15 )
        *(_DWORD *)(v13 + 936) &= ~2u;
      return 0x7FFFFFFF;
    }
    v10 = 0x7FFFFFFF;
    if ( a3 <= 0x7FFFFFFF )
    {
      if ( !*((_QWORD *)v14.locinfo + 38) )
      {
        v11 = sub_1400285C0(a1, a2, a3, &v14);
        if ( v15 )
          *(_DWORD *)(v13 + 936) &= ~2u;
        return v11;
      }
      v12 = _acrt_CompareStringA(&v14, a3, a2, a3, *((_DWORD *)v14.locinfo + 5));
      if ( v12 )
        v10 = v12 - 2;
      else
        *(_DWORD *)sub_140012138() = 22;
    }
    else
    {
      *(_DWORD *)sub_140012138() = 22;
      invalid_parameter_noinfo();
    }
    if ( v15 )
      *(_DWORD *)(v13 + 936) &= ~2u;
  }
  else
  {
    if ( v9 )
      *(_DWORD *)(v7 + 936) &= ~2u;
    return 0;
  }
  return v10;
}


// --- Function: sub_140027524 ---
__int64 __fastcall sub_140027524(_BYTE *a1, _BYTE *a2)
{
  WCHAR *v4; // rdi
  unsigned int v5; // ebx
  unsigned int v6; // er9
  int v7; // eax
  unsigned int v8; // ebx
  __int64 v10; // [rsp+28h] [rbp-39h] BYREF
  __int64 v11; // [rsp+30h] [rbp-31h]
  char v12; // [rsp+40h] [rbp-21h]
  __int64 v13[2]; // [rsp+48h] [rbp-19h] BYREF
  LPCWSTR lpValue; // [rsp+58h] [rbp-9h]
  __int64 v15; // [rsp+60h] [rbp-1h]
  __int64 v16; // [rsp+68h] [rbp+7h]
  char v17; // [rsp+70h] [rbp+Fh]
  __int64 v18[2]; // [rsp+78h] [rbp+17h] BYREF
  LPCWSTR lpName; // [rsp+88h] [rbp+27h]
  __int64 v20; // [rsp+90h] [rbp+2Fh]
  __int64 v21; // [rsp+98h] [rbp+37h]
  char v22; // [rsp+A0h] [rbp+3Fh]
  char v23; // [rsp+D8h] [rbp+77h] BYREF

  v18[0] = 0i64;
  v18[1] = 0i64;
  lpName = 0i64;
  v20 = 0i64;
  v4 = 0i64;
  v21 = 0i64;
  v22 = 0;
  v13[0] = 0i64;
  v13[1] = 0i64;
  lpValue = 0i64;
  v15 = 0i64;
  v16 = 0i64;
  v17 = 0;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&v10, 0i64);
  v5 = 65001;
  if ( *(_DWORD *)(v11 + 12) == 65001 )
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v6 = 65001;
  }
  else if ( (unsigned int)sub_1400190A0() )
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v6 = 0;
  }
  else
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v6 = 1;
  }
  if ( (unsigned int)sub_140015808(a1, (__int64)v18, (__int64)&v23, v6) )
    goto LABEL_25;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&v10, 0i64);
  if ( *(_DWORD *)(v11 + 12) == 65001 )
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
  }
  else if ( (unsigned int)sub_1400190A0() )
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v5 = 0;
  }
  else
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v5 = 1;
  }
  v7 = sub_140015808(a2, (__int64)v13, (__int64)&v23, v5);
  v4 = (WCHAR *)lpValue;
  if ( v7 )
LABEL_25:
    v8 = 0;
  else
    v8 = SetEnvironmentVariableW(lpName, lpValue);
  if ( v17 )
    sub_140018D90(v4);
  if ( v22 )
    sub_140018D90((LPVOID)lpName);
  return v8;
}


// --- Function: sub_140027718 ---
__int64 __fastcall sub_140027718(unsigned int a1, __int16 *a2, unsigned __int64 a3, unsigned int a4, char a5)
{
  __int16 *v8; // r10
  unsigned __int64 v9; // rbx
  __int16 *v10; // r8
  _WORD *v11; // rsi
  __int16 *v12; // r9
  unsigned int v13; // edx
  __int16 v14; // ax
  __int16 v16; // cx

  v8 = a2;
  v9 = 0i64;
  if ( a5 )
  {
    *a2 = 45;
    v8 = a2 + 1;
    v9 = 1i64;
    a1 = -a1;
  }
  v10 = v8;
  do
  {
    v11 = v8 + 1;
    v12 = v8;
    v13 = a1 % a4;
    a1 /= a4;
    v14 = 87;
    if ( v13 <= 9 )
      v14 = 48;
    ++v9;
    *v8 = v13 + v14;
    if ( !a1 )
      break;
    ++v8;
  }
  while ( v9 < a3 );
  if ( v9 < a3 )
  {
    *v11 = 0;
    do
    {
      v16 = *v12;
      *v12-- = *v10;
      *v10++ = v16;
    }
    while ( v10 < v12 );
    return 0i64;
  }
  else
  {
    *a2 = 0;
    *(_DWORD *)sub_140012138() = 34;
    invalid_parameter_noinfo();
    return 34i64;
  }
}


// --- Function: sub_140027880 ---
__int64 __fastcall sub_140027880(unsigned __int16 *a1, unsigned __int16 *a2, __int64 a3)
{
  __int64 v3; // r9
  __int64 result; // rax
  int v7; // ecx
  int v8; // er8
  int v9; // edx
  int v10; // edx

  v3 = a3;
  if ( !a3 )
    return 0i64;
  do
  {
    v7 = *a1++;
    v8 = *a2++;
    if ( v7 != v8 )
    {
      v9 = v7 + 32;
      if ( (unsigned int)(v7 - 65) > 0x19 )
        v9 = v7;
      v7 = v9;
      v10 = v8 + 32;
      if ( (unsigned int)(v8 - 65) > 0x19 )
        v10 = v8;
      v8 = v10;
    }
    result = (unsigned int)(v7 - v8);
    if ( v7 != v8 )
      break;
    if ( !v7 )
      break;
    --v3;
  }
  while ( v3 );
  return result;
}


// --- Function: sub_1400278F0 ---
__int64 __fastcall sub_1400278F0(__int64 a1, __int64 a2, __int64 a3)
{
  if ( dword_1400417F8 )
    return sub_140027920(a1, a2, a3, 0i64);
  if ( a1 && a2 )
    return sub_140027880((unsigned __int16 *)a1, (unsigned __int16 *)a2, a3);
  return sub_14001FE60(a1, a2);
}


// --- Function: sub_140027920 ---
__int64 __fastcall sub_140027920(
        unsigned __int16 *a1,
        unsigned __int16 *a2,
        __int64 a3,
        struct __crt_locale_pointers *a4)
{
  __int64 v4; // rbp
  unsigned __int16 *v5; // r14
  unsigned __int16 *v6; // rbx
  int v8; // eax
  struct __crt_locale_data *locinfo; // rdx
  unsigned int v10; // edi
  __int64 v11; // rcx
  unsigned __int16 v12; // ax
  __int64 v13; // rcx
  int v14; // esi
  int v15; // edi
  unsigned __int16 v16; // ax
  __int64 v17; // [rsp+20h] [rbp-38h]
  struct __crt_locale_pointers v18; // [rsp+28h] [rbp-30h] BYREF
  char v19; // [rsp+38h] [rbp-20h]

  v4 = a3;
  v5 = a2;
  v6 = a1;
  if ( a1 && a2 )
  {
    if ( a3 )
    {
      v19 = 0;
      if ( a4 )
      {
        v18 = *a4;
      }
      else if ( dword_1400417F8 )
      {
        v17 = sub_140019FF4();
        v18.locinfo = *(struct __crt_locale_data **)(v17 + 144);
        v18.mbcinfo = *(struct __crt_multibyte_data **)(v17 + 136);
        sub_14001A210(v17, (__int64 *)&v18);
        sub_14001A27C(v17, (__int64 *)&v18.mbcinfo);
        v8 = *(_DWORD *)(v17 + 936);
        if ( (v8 & 2) == 0 )
        {
          *(_DWORD *)(v17 + 936) = v8 | 2;
          v19 = 1;
        }
      }
      else
      {
        v18 = *(struct __crt_locale_pointers *)&off_14003F458;
      }
      locinfo = v18.locinfo;
      if ( *((_QWORD *)v18.locinfo + 39) )
      {
        do
        {
          LOWORD(v11) = *v6++;
          if ( (unsigned __int16)v11 >= 0x100u )
          {
            v12 = sub_1400269D4(v11, &v18);
            locinfo = v18.locinfo;
          }
          else
          {
            v11 = (unsigned __int8)v11;
            if ( (*((_BYTE *)&unk_140031620 + 2 * (unsigned __int8)v11 + 2) & 1) != 0 )
              LOBYTE(v11) = *(_BYTE *)(v11 + *((_QWORD *)locinfo + 34));
            v12 = (unsigned __int8)v11;
          }
          LOWORD(v13) = *v5++;
          v14 = v12;
          v15 = v12;
          if ( (unsigned __int16)v13 >= 0x100u )
          {
            v16 = sub_1400269D4(v13, &v18);
            locinfo = v18.locinfo;
          }
          else
          {
            v13 = (unsigned __int8)v13;
            if ( (*((_BYTE *)&unk_140031620 + 2 * (unsigned __int8)v13 + 2) & 1) != 0 )
              LOBYTE(v13) = *(_BYTE *)(v13 + *((_QWORD *)locinfo + 34));
            v16 = (unsigned __int8)v13;
          }
          v10 = v15 - v16;
          if ( v10 )
            break;
          if ( !v14 )
            break;
          --v4;
        }
        while ( v4 );
      }
      else
      {
        v10 = sub_140027880(v6, v5, v4);
      }
      if ( v19 )
        *(_DWORD *)(v17 + 936) &= ~2u;
      return v10;
    }
    else
    {
      return 0i64;
    }
  }
  else
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 0x7FFFFFFFi64;
  }
}


// --- Function: sub_140027B00 ---
__int64 __fastcall sub_140027B00(char *a1, char *a2)
{
  int v3; // ecx
  unsigned int v4; // eax
  signed __int64 v5; // r8

  v3 = *(unsigned __int16 *)a2;
  v4 = *(unsigned __int16 *)a1 - v3;
  if ( !v4 )
  {
    v5 = a1 - a2;
    do
    {
      if ( !(_WORD)v3 )
        break;
      v3 = *((unsigned __int16 *)a2 + 1);
      a2 += 2;
      v4 = *(unsigned __int16 *)&a2[v5] - v3;
    }
    while ( !v4 );
  }
  return ((int)v4 > 0) - (v4 >> 31);
}


// --- Function: sub_140027B40 ---
__int64 __fastcall sub_140027B40(_DWORD *a1, unsigned int a2, int a3)
{
  unsigned int v3; // er8

  v3 = a3 & 0xFFF7FFFF;
  if ( (v3 & a2 & 0xFCF0FCE0) != 0 )
  {
    if ( a1 )
      *a1 = sub_140028BB0(0i64, 0i64);
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 22i64;
  }
  else
  {
    if ( a1 )
      *a1 = sub_140028BB0(a2, v3);
    else
      sub_140028BB0(a2, v3);
    return 0i64;
  }
}


// --- Function: sub_140027BD0 ---
__int64 __fastcall sub_140027BD0(__int64 a1)
{
  unsigned int v2; // edi
  fenv_t Env; // [rsp+30h] [rbp+8h] BYREF

  sub_140026830(*(_DWORD *)a1);
  sub_140026960(*(_DWORD *)(a1 + 4));
  v2 = 0;
  Env = 0i64;
  if ( fegetenv(&Env) || *(_DWORD *)a1 != Env._Fe_ctl )
    return 1i64;
  LOBYTE(v2) = *(_DWORD *)(a1 + 4) != Env._Fe_stat;
  return v2;
}


// --- Function: sub_140027C40 ---
__int64 __fastcall sub_140027C40(fenv_t *a1)
{
  fenv_t v2; // rax
  fenv_t Env; // [rsp+38h] [rbp+10h] BYREF

  Env = 0i64;
  if ( fegetenv(&Env) )
    return 1i64;
  v2 = Env;
  Env._Fe_ctl |= 0x1Fu;
  *a1 = v2;
  if ( (unsigned int)sub_140027BD0((__int64)&Env) )
    return 1i64;
  sub_140028B40();
  return 0i64;
}


// --- Function: sub_140027CA0 ---
// local variable allocation has failed, the output may be wrong!
double __fastcall sub_140027CA0(double result)
{
  double v1; // rdx
  unsigned __int64 v2; // rax
  _BOOL8 v3; // r9
  unsigned __int64 v4; // r8
  __int64 v5; // rax

  if ( dword_14003F098 >= 2 )
  {
    *(__m128d *)&result = _mm_round_sd(*(__m128d *)&result, *(__m128d *)&result, 10);
  }
  else
  {
    v1 = result;
    v2 = *(_QWORD *)&result & 0x7FFFFFFFFFFFFFFFi64;
    v3 = *(_QWORD *)&result != (*(_QWORD *)&result & 0x7FFFFFFFFFFFFFFFi64);
    v4 = (*(_QWORD *)&result & 0x7FFFFFFFFFFFFFFFui64) >> 52;
    if ( v4 < 0x433 )
    {
      if ( v4 >= 0x3FF )
      {
        v5 = *(_QWORD *)&result & ~((1i64 << (51 - (unsigned __int8)v4)) - 1);
        *(_OWORD *)&result = (unsigned __int64)v5;
        if ( !v3 && v5 != *(_QWORD *)&v1 )
          return *(double *)&v5 + 1.0;
      }
      else if ( v2 )
      {
        if ( *(_QWORD *)&result == (*(_QWORD *)&result & 0x7FFFFFFFFFFFFFFFi64) )
          *(_OWORD *)&result = 0x3FF0000000000000ui64;
        else
          *(_OWORD *)&result = 0x8000000000000000ui64;
      }
    }
    else if ( v2 > 0x7FF0000000000000i64 )
    {
      *(_OWORD *)&result = *(_QWORD *)&result | 0x8000000000000ui64;
    }
  }
  return result;
}


// --- Function: sub_140028370 ---
BOOL sub_140028370()
{
  BOOL result; // eax

  if ( (unsigned __int64)hObject <= 0xFFFFFFFFFFFFFFFDui64 )
    return CloseHandle(hObject);
  return result;
}


// --- Function: sub_1400284D4 ---
__int64 sub_1400284D4()
{
  return _guard_check_icall_fptr();
}


// --- Function: sub_1400284F0 ---
__int64 __fastcall sub_1400284F0(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  if ( !a1 || !a2 || a3 > 0x7FFFFFFF )
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
  }
  return 0x7FFFFFFFi64;
}


// --- Function: sub_140028530 ---
__int64 __fastcall sub_140028530(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  unsigned __int64 v3; // r10
  unsigned __int8 *v4; // rbx
  unsigned __int8 *v5; // r11
  __int64 result; // rax
  int v7; // ecx
  int v8; // er8
  int v9; // edx

  v3 = a3;
  v4 = (unsigned __int8 *)a2;
  v5 = (unsigned __int8 *)a1;
  if ( dword_1400417F8 )
    return sub_1400285C0(a1, a2, a3, 0i64);
  if ( !a1 || !a2 || a3 > 0x7FFFFFFF )
    return sub_1400284F0(a1, a2, a3);
  if ( !a3 )
    return 0i64;
  do
  {
    v7 = *v5++;
    v8 = *v4++;
    if ( v7 != v8 )
    {
      v9 = v7 + 32;
      if ( (unsigned int)(v7 - 65) > 0x19 )
        v9 = v7;
      v7 = v9;
      if ( (unsigned int)(v8 - 65) <= 0x19 )
        v8 += 32;
    }
    result = (unsigned int)(v7 - v8);
    if ( v7 != v8 )
      break;
    if ( !v7 )
      break;
    --v3;
  }
  while ( v3 );
  return result;
}


// --- Function: sub_1400285C0 ---
__int64 __fastcall sub_1400285C0(unsigned __int8 *a1, __int64 a2, unsigned __int64 a3, __int128 *a4)
{
  unsigned __int64 v4; // rbx
  __int64 v5; // rdi
  unsigned __int8 *v6; // rsi
  __int64 result; // rax
  char v8; // r8
  int v9; // eax
  __int64 v10; // r9
  __int64 v11; // rax
  int v12; // edx
  __int64 v13; // [rsp+20h] [rbp-28h]
  __int128 v14; // [rsp+28h] [rbp-20h] BYREF
  char v15; // [rsp+38h] [rbp-10h]

  v4 = a3;
  v5 = a2;
  v6 = a1;
  if ( a1 && a2 && a3 <= 0x7FFFFFFF )
  {
    if ( a3 )
    {
      v8 = 0;
      v15 = 0;
      if ( a4 )
      {
        v14 = *a4;
      }
      else if ( dword_1400417F8 )
      {
        v13 = sub_140019FF4();
        *(_QWORD *)&v14 = *(_QWORD *)(v13 + 144);
        *((_QWORD *)&v14 + 1) = *(_QWORD *)(v13 + 136);
        sub_14001A210(v13, (__int64 *)&v14);
        sub_14001A27C(v13, (__int64 *)&v14 + 1);
        v9 = *(_DWORD *)(v13 + 936);
        if ( (v9 & 2) != 0 )
        {
          v8 = v15;
        }
        else
        {
          v8 = 1;
          *(_DWORD *)(v13 + 936) = v9 | 2;
          v15 = 1;
        }
      }
      else
      {
        v14 = *(_OWORD *)&off_14003F458;
      }
      v10 = *(_QWORD *)(v14 + 272);
      do
      {
        v11 = *v6++;
        ++v5;
        v12 = *(unsigned __int8 *)(v11 + v10);
        result = v12 - (unsigned int)*(unsigned __int8 *)(*(unsigned __int8 *)(v5 - 1) + v10);
        if ( (_DWORD)result )
          break;
        if ( !v12 )
          break;
        --v4;
      }
      while ( v4 );
      if ( v8 )
        *(_DWORD *)(v13 + 936) &= ~2u;
    }
    else
    {
      return 0i64;
    }
  }
  else
  {
    *(_DWORD *)sub_140012138() = 22;
    invalid_parameter_noinfo();
    return 0x7FFFFFFFi64;
  }
  return result;
}


// --- Function: sub_14002871C ---
__int64 __fastcall sub_14002871C(
        __int64 a1,
        __int64 a2,
        DWORD a3,
        const char *a4,
        int a5,
        char *String,
        int a7,
        UINT CodePage)
{
  int v8; // edi
  int v11; // esi
  UINT v12; // er15
  BYTE *LeadByte; // rax
  BYTE *v15; // rax
  int v16; // eax
  unsigned int v17; // er13
  unsigned __int64 v18; // rdx
  __int64 v19; // rax
  void *v20; // rsp
  WCHAR *v21; // rbx
  WCHAR *v22; // rax
  int v23; // eax
  int v24; // er12
  unsigned __int64 v25; // rcx
  __int64 v26; // rax
  void *v27; // rsp
  WCHAR *v28; // rdi
  WCHAR *v29; // rax
  WCHAR *v30; // r14
  WCHAR *v31; // rcx
  bool v32; // zf
  unsigned int v33; // edi
  _BYTE v34[32]; // [rsp+0h] [rbp-50h] BYREF
  DWORD v35; // [rsp+50h] [rbp+0h] BYREF
  const CHAR *v36; // [rsp+58h] [rbp+8h]
  __int64 v37; // [rsp+60h] [rbp+10h]
  struct _cpinfo CPInfo; // [rsp+68h] [rbp+18h] BYREF

  v8 = a5;
  v35 = a3;
  v37 = a2;
  v36 = String;
  if ( a5 <= 0 )
  {
    if ( a5 < -1 )
      return 0i64;
  }
  else
  {
    v8 = _strncnt(a4, a5);
  }
  v11 = a7;
  if ( a7 <= 0 )
  {
    if ( a7 < -1 )
      return 0i64;
  }
  else
  {
    v11 = _strncnt(String, a7);
  }
  v12 = CodePage;
  if ( !CodePage )
    v12 = *(_DWORD *)(*(_QWORD *)a1 + 12i64);
  if ( !v8 || !v11 )
  {
    memset(&CPInfo, 0, sizeof(CPInfo));
    if ( v8 == v11 )
      return 2i64;
    if ( v11 > 1 )
      return 1i64;
    if ( v8 > 1 )
      return 3i64;
    if ( !GetCPInfo(v12, &CPInfo) )
      return 0i64;
    if ( v8 > 0 )
    {
      if ( CPInfo.MaxCharSize >= 2 )
      {
        LeadByte = CPInfo.LeadByte;
        if ( CPInfo.LeadByte[0] )
        {
          while ( LeadByte[1] )
          {
            if ( (unsigned int)*a4 >= *LeadByte && (unsigned int)*a4 <= LeadByte[1] )
              return 2i64;
            LeadByte += 2;
            if ( !*LeadByte )
              return 3i64;
          }
        }
      }
      return 3i64;
    }
    if ( v11 > 0 )
    {
      if ( CPInfo.MaxCharSize >= 2 )
      {
        v15 = CPInfo.LeadByte;
        if ( CPInfo.LeadByte[0] )
        {
          while ( v15[1] )
          {
            if ( (unsigned __int8)*String >= *v15 && (unsigned __int8)*String <= v15[1] )
              return 2i64;
            v15 += 2;
            if ( !*v15 )
              return 1i64;
          }
        }
      }
      return 1i64;
    }
  }
  v16 = sub_14001FCE8(v12, 9, a4, v8, 0i64, 0);
  v17 = v16;
  if ( !v16 )
    return 0i64;
  v18 = (2i64 * v16 + 16) & -(__int64)(2i64 * v16 < (unsigned __int64)(2i64 * v16 + 16));
  if ( !v18 )
    return 0i64;
  if ( v18 > 0x400 )
  {
    v22 = (WCHAR *)malloc_base(v18);
    v21 = v22;
    if ( !v22 )
      goto LABEL_41;
    *(_DWORD *)v22 = 56797;
  }
  else
  {
    v19 = v18 + 15;
    if ( v18 + 15 <= v18 )
      v19 = 0xFFFFFFFFFFFFFF0i64;
    v20 = alloca(v19 & 0xFFFFFFFFFFFFFFF0ui64);
    v21 = (WCHAR *)&v35;
    if ( v34 == (_BYTE *)-80i64 )
      return 0i64;
    v35 = 52428;
  }
  v21 += 8;
LABEL_41:
  if ( !v21 )
    return 0i64;
  if ( !sub_14001FCE8(v12, 1, a4, v8, v21, v17) )
    goto LABEL_63;
  v23 = sub_14001FCE8(v12, 9, String, v11, 0i64, 0);
  v24 = v23;
  if ( !v23 )
    goto LABEL_63;
  v25 = (2i64 * v23 + 16) & -(__int64)(2i64 * v23 < (unsigned __int64)(2i64 * v23 + 16));
  if ( !v25 )
    goto LABEL_63;
  if ( v25 > 0x400 )
  {
    v29 = (WCHAR *)malloc_base(v25);
    v28 = v29;
    if ( !v29 )
      goto LABEL_53;
    *(_DWORD *)v29 = 56797;
  }
  else
  {
    v26 = v25 + 15;
    if ( v25 + 15 <= v25 )
      v26 = 0xFFFFFFFFFFFFFF0i64;
    v27 = alloca(v26 & 0xFFFFFFFFFFFFFFF0ui64);
    v28 = (WCHAR *)&v35;
    if ( v34 == (_BYTE *)-80i64 )
      goto LABEL_63;
    v35 = 52428;
  }
  v28 += 8;
LABEL_53:
  if ( !v28 )
  {
LABEL_63:
    v31 = v21 - 8;
    v32 = *((_DWORD *)v21 - 4) == 56797;
LABEL_64:
    if ( v32 )
      sub_140018D90(v31);
    return 0i64;
  }
  v30 = v28 - 8;
  if ( !sub_14001FCE8(v12, 1, v36, v11, v28, v24) )
  {
    if ( *(_DWORD *)v30 == 56797 )
      sub_140018D90(v30);
    v31 = v21 - 8;
    v32 = *((_DWORD *)v21 - 4) == 56797;
    goto LABEL_64;
  }
  v33 = sub_1400190EC(v37, v35, v21, v17, v28, v24, 0i64, 0i64, 0i64);
  if ( *(_DWORD *)v30 == 56797 )
    sub_140018D90(v30);
  if ( *((_DWORD *)v21 - 4) == 56797 )
    sub_140018D90(v21 - 8);
  return v33;
}


// --- Function: sub_140028B40 ---
int sub_140028B40()
{
  char v0; // al
  char v1; // r9
  int v2; // er8
  int v3; // ecx
  int v4; // edx
  int result; // eax

  v0 = sub_14001F870();
  v1 = v0;
  if ( (v0 & 0x3F) == 0 )
    return 0;
  v2 = (16 * (v0 & 1)) | 8;
  if ( (v0 & 4) == 0 )
    v2 = 16 * (v0 & 1);
  v3 = v2 | 4;
  if ( (v0 & 8) == 0 )
    v3 = v2;
  v4 = v3 | 2;
  if ( (v0 & 0x10) == 0 )
    v4 = v3;
  result = v4 | 1;
  if ( (v1 & 0x20) == 0 )
    result = v4;
  if ( (v1 & 2) != 0 )
    return result | 0x80000;
  return result;
}


// --- Function: sub_140028BB0 ---
// attributes: thunk
__int64 __fastcall sub_140028BB0(__int64 a1, __int64 a2)
{
  return sub_140028BC0(a1, a2);
}


// --- Function: sub_140028BC0 ---
__int64 __fastcall sub_140028BC0(int a1, int a2)
{
  int v3; // edi
  unsigned int fpsw_inline; // eax
  __int16 v5; // r11
  int v6; // er10
  int v7; // ecx
  int v8; // edx
  int v9; // ecx
  unsigned int v10; // edx
  int v11; // eax
  int v12; // er11
  int v13; // er11
  int v14; // er8
  int v15; // edx
  int v16; // ecx
  int v17; // edx
  int v18; // ecx
  unsigned int v19; // ebx
  int v20; // eax
  int v21; // er8
  int v22; // edx
  int v23; // ecx
  int v24; // edx
  int v25; // ecx
  int v26; // eax
  int v27; // ebx
  int v28; // ebx

  v3 = a2 & 0x308031F;
  fpsw_inline = get_fpsw_inline();
  v5 = fpsw_inline;
  v6 = (fpsw_inline >> 3) & 0x10 | 8;
  if ( (fpsw_inline & 0x200) == 0 )
    v6 = (fpsw_inline >> 3) & 0x10;
  v7 = v6 | 4;
  if ( (fpsw_inline & 0x400) == 0 )
    v7 = v6;
  v8 = v7 | 2;
  if ( (fpsw_inline & 0x800) == 0 )
    v8 = v7;
  v9 = v8 | 1;
  if ( (fpsw_inline & 0x1000) == 0 )
    v9 = v8;
  v10 = v9 | 0x80000;
  if ( (fpsw_inline & 0x100) == 0 )
    v10 = v9;
  v11 = fpsw_inline & 0x6000;
  if ( v11 )
  {
    switch ( v11 )
    {
      case 8192:
        v10 |= 0x100u;
        break;
      case 16384:
        v10 |= 0x200u;
        break;
      case 24576:
        v10 |= 0x300u;
        break;
    }
  }
  v12 = (v5 & 0x8040) - 64;
  if ( v12 )
  {
    v13 = v12 - 32704;
    if ( v13 )
    {
      if ( v13 == 64 )
        v10 |= 0x1000000u;
    }
    else
    {
      v10 |= 0x3000000u;
    }
  }
  else
  {
    v10 |= 0x2000000u;
  }
  v14 = v3 & a1 | v10 & ~v3;
  if ( v14 != v10 )
  {
    v15 = (8 * (v14 & 0x10)) | 0x200;
    if ( (v14 & 8) == 0 )
      v15 = 8 * (v14 & 0x10);
    v16 = v15 | 0x400;
    if ( (v14 & 4) == 0 )
      v16 = v15;
    v17 = v16 | 0x800;
    if ( (v14 & 2) == 0 )
      v17 = v16;
    v18 = v17 | 0x1000;
    if ( (v14 & 1) == 0 )
      v18 = v17;
    v19 = v18 | 0x100;
    if ( (v14 & 0x80000) == 0 )
      v19 = v18;
    v20 = v14 & 0x300;
    if ( (v14 & 0x300) != 0 )
    {
      switch ( v20 )
      {
        case 256:
          v19 |= 0x2000u;
          break;
        case 512:
          v19 |= 0x4000u;
          break;
        case 768:
          v19 |= 0x6000u;
          break;
      }
    }
    v21 = v14 & 0x3000000;
    switch ( v21 )
    {
      case 16777216:
        v19 |= 0x8040u;
        break;
      case 33554432:
        v19 |= 0x40u;
        break;
      case 50331648:
        v19 |= 0x8000u;
        break;
    }
    if ( byte_14003FC78 && (v19 & 0x40) != 0 )
    {
      set_fpsw_inline(v19);
    }
    else
    {
      v19 &= ~0x40u;
      set_fpsw_inline(v19);
    }
    v22 = (v19 >> 3) & 0x10 | 8;
    if ( (v19 & 0x200) == 0 )
      v22 = (v19 >> 3) & 0x10;
    v23 = v22 | 4;
    if ( (v19 & 0x400) == 0 )
      v23 = v22;
    v24 = v23 | 2;
    if ( (v19 & 0x800) == 0 )
      v24 = v23;
    v25 = v24 | 1;
    if ( (v19 & 0x1000) == 0 )
      v25 = v24;
    v10 = v25 | 0x80000;
    if ( (v19 & 0x100) == 0 )
      v10 = v25;
    v26 = v19 & 0x6000;
    if ( (v19 & 0x6000) != 0 )
    {
      switch ( v26 )
      {
        case 8192:
          v10 |= 0x100u;
          break;
        case 16384:
          v10 |= 0x200u;
          break;
        case 24576:
          v10 |= 0x300u;
          break;
      }
    }
    v27 = (v19 & 0x8040) - 64;
    if ( v27 )
    {
      v28 = v27 - 32704;
      if ( !v28 )
        return v10 | 0x3000000;
      if ( v28 == 64 )
        return v10 | 0x1000000;
    }
    else
    {
      v10 |= 0x2000000u;
    }
  }
  return v10;
}


// --- Function: sub_140028E60 ---
__int64 __fastcall sub_140028E60(int a1, __int64 *a2)
{
  __int64 v2; // rdi
  unsigned int v3; // ebx
  char v5; // bp
  __int64 fpsw_inline; // rax
  __int64 v8; // rsi

  v2 = 0i64;
  v3 = a1 & 0x1F;
  v5 = a1;
  if ( !a1 )
    return 0i64;
  fpsw_inline = get_fpsw_inline();
  *a2 = fpsw_inline;
  v8 = fpsw_inline;
  if ( (v5 & 8) != 0 && (fpsw_inline & 0x80u) != 0i64 )
  {
    v2 = 1i64;
    v3 &= ~8u;
  }
  else if ( (v5 & 4) != 0 && (fpsw_inline & 0x200) != 0 )
  {
    v2 = 4i64;
    v3 &= ~4u;
  }
  else if ( (v5 & 1) != 0 && (fpsw_inline & 0x400) != 0 )
  {
    v2 = 8i64;
    v3 &= ~1u;
  }
  else if ( (v5 & 2) != 0 && (fpsw_inline & 0x800) != 0 )
  {
    v3 &= ~2u;
    v2 = v5 & 0x10;
  }
  if ( (v5 & 0x10) != 0 && (fpsw_inline & 0x1000) != 0 )
  {
    v2 |= 0x20ui64;
    v3 &= ~0x10u;
  }
  if ( v3 )
    sub_14001F890(8064, 65472);
  if ( v2 && (~v8 & v2) != 0 )
  {
    if ( v3 )
      sub_14001F930(v2);
    else
      set_fpsw_inline(v2 | v8);
  }
  return v3;
}


// --- Function: sub_140028F70 ---
double __fastcall sub_140028F70(__int64 a1, int a2, __int64 a3, int a4, int a5, int a6, __int64 a7, __int64 a8, int a9)
{
  int v12; // eax
  __int64 v13; // xmm6_8
  double v15; // [rsp+30h] [rbp-D0h] BYREF
  __int64 v16; // [rsp+38h] [rbp-C8h] BYREF
  int v17[2]; // [rsp+40h] [rbp-C0h] BYREF
  __int64 v18; // [rsp+48h] [rbp-B8h]
  __int64 v19; // [rsp+50h] [rbp-B0h]
  __int64 v20; // [rsp+58h] [rbp-A8h]
  double v21; // [rsp+60h] [rbp-A0h]
  __int128 v22[3]; // [rsp+70h] [rbp-90h] BYREF
  __int128 v23; // [rsp+A0h] [rbp-60h]
  __int128 v24; // [rsp+B0h] [rbp-50h]
  __int128 v25; // [rsp+C0h] [rbp-40h]
  __int128 v26; // [rsp+D0h] [rbp-30h]

  v16 = 0i64;
  v15 = *(double *)&a3;
  v12 = sub_140028E60(a5, &v16);
  v13 = a8;
  if ( v12 )
  {
    memset(v22, 0, sizeof(v22));
    v23 = 0i64;
    v24 = 0i64;
    v25 = 0i64;
    v26 = 0i64;
    if ( a9 == 2 )
    {
      *(_QWORD *)&v23 = a8;
      LODWORD(v24) = 3;
    }
    sub_14001F4F0((int)v22, (int)&v16, a5, a2, (__int64)&a7, (__int64)&v15);
  }
  if ( sub_1400170D0() && a4 )
  {
    v19 = a7;
    v21 = v15;
    v17[1] = 0;
    v20 = v13;
    v17[0] = a4;
    v18 = a1;
    if ( !(unsigned int)sub_140017100((__int64)v17) )
      sub_14001F830(a4);
    return v21;
  }
  else
  {
    sub_14001F830(a4);
    return v15;
  }
}


// --- Function: sub_1400290E0 ---
__int64 sub_1400290E0()
{
  int v0; // er8
  __int64 result; // rax

  v0 = 0;
  _RAX = 1i64;
  dword_140041E40 = 0;
  __asm { cpuid }
  if ( (_RCX & 0x18001000) == 402657280 )
  {
    __asm { xgetbv }
    if ( (_RAX & 6) == 6 )
    {
      v0 = 1;
      dword_140041E40 = 1;
    }
    else
    {
      v0 = dword_140041E40;
    }
  }
  result = 0i64;
  if ( (v0 & 1) != 0 )
  {
    __asm { cpuid }
    if ( (int)_RAX < 7 )
    {
      result = 0i64;
    }
    else
    {
      _RAX = 7i64;
      __asm { cpuid }
      result = 0i64;
      if ( (_RBX & 0x20) != 0 )
      {
        dword_140041E40 = 3;
        dword_140041E3C = 3;
        return result;
      }
    }
  }
  dword_140041E3C = v0;
  return result;
}


// --- Function: sub_1400291A0 ---
__int64 __fastcall sub_1400291A0(int a1, int a2, int a3)
{
  return sub_1400291C0(a1, a2, a3, 27, (__int64)"log10");
}


// --- Function: sub_1400291C0 ---
// local variable allocation has failed, the output may be wrong!
__m128 __fastcall sub_1400291C0(double a1, double a2, int a3, int a4, __int64 a5)
{
  int v6; // er8
  int v7; // er9
  int v9; // [rsp+20h] [rbp-48h]
  int v10; // [rsp+28h] [rbp-40h]
  __int64 v11; // [rsp+30h] [rbp-38h]

  v6 = a3 - 1;
  if ( !v6 )
  {
    v7 = 2;
    v11 = *(_QWORD *)&a1;
    v10 = 34;
    v9 = 4;
    goto LABEL_5;
  }
  if ( v6 == 1 )
  {
    v7 = 1;
    v11 = *(_QWORD *)&a1;
    v10 = 33;
    v9 = 8;
LABEL_5:
    sub_140028F70(a5, a4, *(__int64 *)&a2, v7, v9, v10, v11, 0i64, 1);
  }
  return *(__m128 *)&a2;
}


// --- Function: sub_1400292B0 ---
__int64 __fastcall sub_1400292B0(__int64 a1)
{
  __int64 result; // rax

  result = sub_140029300(0x140000000ui64);
  if ( (_DWORD)result )
  {
    result = FindPESection(0x140000000ui64, a1 - 0x140000000i64);
    if ( result )
      return *(_DWORD *)(result + 36) >= 0;
  }
  return result;
}


// --- Function: sub_140029300 ---
_BOOL8 __fastcall sub_140029300(__int64 a1)
{
  __int64 v1; // rdx

  if ( *(_WORD *)a1 == 23117 && (v1 = a1 + *(int *)(a1 + 60), *(_DWORD *)v1 == 17744) )
    return *(_WORD *)(v1 + 24) == 523;
  else
    return 0i64;
}


// --- Function: sub_1400294AC ---
__m128i *__fastcall sub_1400294AC(__m128i *a1, unsigned __int8 a2)
{
  __m128i *v2; // r9
  __m128i *v3; // r8
  __m128i *v4; // rdx
  __int64 v5; // rax
  const __m128i *v7; // r10
  __m128i v8; // xmm2
  int v9; // er8
  __m128i v10; // xmm4
  int v11; // er11
  int i; // eax
  __int64 v13; // rcx
  __m128i *v14; // rcx
  __m128i v15; // xmm0
  int v16; // edx
  __int64 v17; // rcx
  __int8 *v18; // rcx
  __m128i v19; // xmm0
  unsigned __int8 v20; // zf
  int v21; // ecx

  v2 = 0i64;
  v3 = a1;
  if ( a2 )
  {
    if ( dword_14003F098 >= 2 )
    {
      while ( ((unsigned __int8)v3 & 0xF) != 0 )
      {
        if ( v3->m128i_i8[0] == a2 )
          v2 = v3;
        if ( !v3->m128i_i8[0] )
          return v2;
        v3 = (__m128i *)((char *)v3 + 1);
      }
      v19 = _mm_cvtsi32_si128(a2);
      while ( 1 )
      {
        v21 = _mm_cmpistri(v19, *v3, 64);
        v20 = _mm_cmpistrz(v19, *v3, 64);
        if ( _mm_cmpistrc(v19, *v3, 64) )
        {
          v2 = (__m128i *)((char *)v3 + v21);
          v20 = _mm_cmpistrz(v19, *v3, 64);
        }
        if ( v20 )
          break;
        ++v3;
      }
    }
    else
    {
      v7 = (const __m128i *)((unsigned __int64)a1 & 0xFFFFFFFFFFFFFFF0ui64);
      v8 = _mm_loadu_si128((const __m128i *)((unsigned __int64)a1 & 0xFFFFFFFFFFFFFFF0ui64));
      v9 = -1 << ((unsigned __int8)a1 & 0xF);
      v10 = _mm_shuffle_epi32(_mm_shufflelo_epi16(_mm_cvtsi32_si128(a2 | (a2 << 8)), 0), 0);
      v11 = v9 & _mm_movemask_epi8(_mm_cmpeq_epi8(v8, v10));
      for ( i = v9 & _mm_movemask_epi8(_mm_cmpeq_epi8(v8, (__m128i)0i64));
            !i;
            v11 = _mm_movemask_epi8(_mm_cmpeq_epi8(v15, v10)) )
      {
        _BitScanReverse((unsigned int *)&v13, v11);
        v14 = (__m128i *)((char *)v7 + v13);
        if ( v11 )
          v2 = v14;
        v15 = _mm_loadu_si128(++v7);
        i = _mm_movemask_epi8(_mm_cmpeq_epi8(v15, (__m128i)0i64));
      }
      v16 = v11 & ((i & -i) - 1);
      _BitScanReverse((unsigned int *)&v17, v16);
      v18 = &v7->m128i_i8[v17];
      if ( v16 )
        return (__m128i *)v18;
    }
    return v2;
  }
  else
  {
    v4 = (__m128i *)((unsigned __int64)a1 & 0xFFFFFFFFFFFFFFF0ui64);
    for ( LODWORD(v5) = (-1 << ((unsigned __int8)a1 & 0xF)) & _mm_movemask_epi8(
                                                                _mm_cmpeq_epi8(
                                                                  (__m128i)0i64,
                                                                  *(__m128i *)((unsigned __int64)a1 & 0xFFFFFFFFFFFFFFF0ui64)));
          !(_DWORD)v5;
          LODWORD(v5) = _mm_movemask_epi8(_mm_cmpeq_epi8((__m128i)0i64, *v4)) )
    {
      ++v4;
    }
    _BitScanForward((unsigned int *)&v5, v5);
    return (__m128i *)((char *)v4 + v5);
  }
}


// --- Function: sub_1400295DC ---
__int8 *__fastcall sub_1400295DC(__int64 a1, unsigned __int8 a2)
{
  const __m128i *v2; // r8
  int v3; // er10
  __int64 v4; // r9
  __m128i v5; // xmm0
  __m128i v6; // xmm4
  __int64 v7; // rdx
  __m128i v8; // xmm1
  __int8 *v9; // rdx

  v2 = (const __m128i *)(a1 & 0xFFFFFFFFFFFFFFF0ui64);
  v3 = a2 | (a2 << 8);
  v4 = 0i64;
  v5 = _mm_loadu_si128((const __m128i *)(a1 & 0xFFFFFFFFFFFFFFF0ui64));
  v6 = _mm_shuffle_epi32(_mm_shufflelo_epi16(_mm_cvtsi32_si128(v3), 0), 0);
  for ( LODWORD(v7) = (-1 << (a1 & 0xF)) & _mm_movemask_epi8((__m128i)_mm_or_ps(
                                                                        (__m128)_mm_cmpeq_epi8(v5, v6),
                                                                        (__m128)_mm_cmpeq_epi8(v5, (__m128i)0i64)));
        !(_DWORD)v7;
        LODWORD(v7) = _mm_movemask_epi8((__m128i)_mm_or_ps(
                                                   (__m128)_mm_cmpeq_epi8(v8, v6),
                                                   (__m128)_mm_cmpeq_epi8(v8, (__m128i)0i64))) )
  {
    v8 = _mm_loadu_si128(++v2);
  }
  _BitScanForward((unsigned int *)&v7, v7);
  v9 = &v2->m128i_i8[v7];
  if ( *v9 == (_BYTE)v3 )
    return v9;
  return (__int8 *)v4;
}


// --- Function: sub_14002965C ---
const __m128i *__fastcall sub_14002965C(const __m128i *a1, unsigned __int16 a2)
{
  int v2; // er10
  __int64 v4; // r9
  __m128i v5; // xmm2
  __m128i v6; // xmm0
  unsigned int v7; // eax
  __int64 v8; // rax
  __int64 v9; // rdx
  unsigned __int16 *v10; // rdx

  v2 = a2;
  v4 = 0i64;
  v5 = _mm_shuffle_epi32(_mm_shufflelo_epi16(_mm_cvtsi32_si128(a2), 0), 0);
  while ( ((unsigned __int16)a1 & 0xFFFu) > 0xFF0ui64 )
  {
    if ( a1->m128i_i16[0] == a2 )
      return a1;
    if ( !a1->m128i_i16[0] )
      return 0i64;
    v8 = 2i64;
LABEL_8:
    a1 = (const __m128i *)((char *)a1 + v8);
  }
  v6 = _mm_loadu_si128(a1);
  v7 = _mm_movemask_epi8((__m128i)_mm_or_ps((__m128)_mm_cmpeq_epi16((__m128i)0i64, v6), (__m128)_mm_cmpeq_epi16(v6, v5)));
  if ( !v7 )
  {
    v8 = 16i64;
    goto LABEL_8;
  }
  _BitScanForward((unsigned int *)&v9, v7);
  v10 = (unsigned __int16 *)((char *)a1->m128i_u16 + v9);
  if ( *v10 == v2 )
    return (const __m128i *)v10;
  return (const __m128i *)v4;
}


// --- Function: _guard_dispatch_icall_nop ---
__int64 __fastcall guard_dispatch_icall_nop()
{
  __int64 (*v0)(void); // rax

  return v0();
}


// --- Function: j__guard_dispatch_icall_nop_0 ---
// attributes: thunk
__int64 __fastcall j__guard_dispatch_icall_nop_0()
{
  __int64 (*v0)(void); // rax

  return v0();
}


// --- Function: j__guard_dispatch_icall_nop ---
// attributes: thunk
__int64 __fastcall j__guard_dispatch_icall_nop()
{
  __int64 (__fastcall *v0)(); // rax

  return v0();
}


// --- Function: sub_140029760 ---
void __fastcall sub_140029760(void *a1, const void *a2, unsigned __int64 a3)
{
  qmemcpy(a1, a2, a3);
}


// --- Function: sub_140029770 ---
void __fastcall sub_140029770(__m128i *_RCX, const __m128i *_RDX, unsigned __int64 _R8)
{
  __int32 v4; // ecx
  __int16 v5; // r9
  __int8 v6; // r10
  __int16 v7; // cx
  __int8 v8; // r9
  __int16 v9; // r8
  __int8 v10; // r9
  __int32 v11; // ecx
  __int16 v12; // r9
  __int8 v13; // r8
  __int32 v14; // ecx
  __int8 v15; // r9
  __int16 v16; // cx
  __int8 v17; // cl
  __int32 v18; // ecx
  __int16 v19; // r8
  __int8 v20; // r8
  __m128i v21; // xmm2
  __m128i *v22; // r9
  __int64 v25; // r9
  __m128i v58; // xmm0
  __m128i v59; // xmm5
  __int64 v60; // r9
  __m128i v61; // xmm2
  __m128i v62; // xmm3
  __m128i v63; // xmm4
  __m128i v64; // xmm2
  __m128i v65; // xmm3
  __m128i v66; // xmm4
  unsigned __int64 v67; // r9
  __m128i v68; // xmm2
  signed __int64 v69; // rdx
  __int8 *v70; // rcx
  __int128 v71; // xmm0
  unsigned __int64 v72; // rcx
  unsigned __int64 v73; // r8
  _OWORD *v74; // r9
  __int128 v75; // xmm1
  unsigned __int64 v76; // r9
  __int128 v77; // xmm0
  __int128 v78; // xmm1
  __int128 v79; // xmm1
  __int128 v80; // xmm1
  __int128 v81; // xmm0
  __int128 v82; // xmm1
  unsigned __int64 i; // r9

  _RAX = _RCX;
  switch ( _R8 )
  {
    case 0ui64:
      return;
    case 1ui64:
      _RCX->m128i_i8[0] = _RDX->m128i_i8[0];
      return;
    case 2ui64:
      _RCX->m128i_i16[0] = _RDX->m128i_i16[0];
      return;
    case 3ui64:
      v13 = _RDX->m128i_i8[2];
      _RCX->m128i_i16[0] = _RDX->m128i_i16[0];
      _RCX->m128i_i8[2] = v13;
      return;
    case 4ui64:
      _RCX->m128i_i32[0] = _RDX->m128i_i32[0];
      return;
    case 5ui64:
      v20 = _RDX->m128i_i8[4];
      _RCX->m128i_i32[0] = _RDX->m128i_i32[0];
      _RCX->m128i_i8[4] = v20;
      return;
    case 6ui64:
      v19 = _RDX->m128i_i16[2];
      _RCX->m128i_i32[0] = _RDX->m128i_i32[0];
      _RCX->m128i_i16[2] = v19;
      return;
    case 7ui64:
      v9 = _RDX->m128i_i16[2];
      v10 = _RDX->m128i_i8[6];
      _RCX->m128i_i32[0] = _RDX->m128i_i32[0];
      _RCX->m128i_i16[2] = v9;
      _RCX->m128i_i8[6] = v10;
      return;
    case 8ui64:
      _RCX->m128i_i64[0] = _RDX->m128i_i64[0];
      return;
    case 9ui64:
      v17 = _RDX->m128i_i8[8];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i8[8] = v17;
      return;
    case 0xAui64:
      v16 = _RDX->m128i_i16[4];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i16[4] = v16;
      return;
    case 0xBui64:
      v7 = _RDX->m128i_i16[4];
      v8 = _RDX->m128i_i8[10];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i16[4] = v7;
      _RAX->m128i_i8[10] = v8;
      return;
    case 0xCui64:
      v18 = _RDX->m128i_i32[2];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i32[2] = v18;
      return;
    case 0xDui64:
      v14 = _RDX->m128i_i32[2];
      v15 = _RDX->m128i_i8[12];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i32[2] = v14;
      _RAX->m128i_i8[12] = v15;
      return;
    case 0xEui64:
      v11 = _RDX->m128i_i32[2];
      v12 = _RDX->m128i_i16[6];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i32[2] = v11;
      _RAX->m128i_i16[6] = v12;
      return;
    case 0xFui64:
      v4 = _RDX->m128i_i32[2];
      v5 = _RDX->m128i_i16[6];
      v6 = _RDX->m128i_i8[14];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i32[2] = v4;
      _RAX->m128i_i16[6] = v5;
      _RAX->m128i_i8[14] = v6;
      return;
    default:
      if ( _R8 <= 0x20 )
      {
        v21 = _mm_loadu_si128((const __m128i *)((char *)_RDX + _R8 - 16));
        *_RCX = _mm_loadu_si128(_RDX);
        *(__m128i *)((char *)&_RCX[-1] + _R8) = v21;
        return;
      }
      v22 = (__m128i *)((char *)_RDX + _R8);
      if ( _RCX <= _RDX )
        v22 = _RCX;
      if ( _RCX < v22 )
      {
        v68 = *_RDX;
        v69 = (char *)_RDX - (char *)_RCX;
        v70 = &_RCX->m128i_i8[_R8];
        v71 = *(_OWORD *)&v70[v69 - 16];
        v72 = (unsigned __int64)(v70 - 16);
        v73 = _R8 - 16;
        if ( (v72 & 0xF) != 0 )
        {
          v74 = (_OWORD *)v72;
          v72 &= 0xFFFFFFFFFFFFFFF0ui64;
          v75 = v71;
          v71 = *(_OWORD *)(v72 + v69);
          *v74 = v75;
          v73 = v72 - (_QWORD)_RAX;
        }
        v76 = v73 >> 7;
        if ( v73 >> 7 )
        {
          for ( *(_OWORD *)v72 = v71; ; *(_OWORD *)v72 = v82 )
          {
            v77 = *(_OWORD *)(v72 + v69 - 16);
            v78 = *(_OWORD *)(v72 + v69 - 32);
            v72 -= 128i64;
            *(_OWORD *)(v72 + 112) = v77;
            *(_OWORD *)(v72 + 96) = v78;
            v79 = *(_OWORD *)(v72 + v69 + 64);
            --v76;
            *(_OWORD *)(v72 + 80) = *(_OWORD *)(v72 + v69 + 80);
            *(_OWORD *)(v72 + 64) = v79;
            v80 = *(_OWORD *)(v72 + v69 + 32);
            *(_OWORD *)(v72 + 48) = *(_OWORD *)(v72 + v69 + 48);
            *(_OWORD *)(v72 + 32) = v80;
            v81 = *(_OWORD *)(v72 + v69 + 16);
            v82 = *(_OWORD *)(v72 + v69);
            if ( !v76 )
              break;
            *(_OWORD *)(v72 + 16) = v81;
          }
          *(_OWORD *)(v72 + 16) = v81;
          v73 &= 0x7Fu;
          v71 = v82;
        }
        for ( i = v73 >> 4; i; --i )
        {
          *(_OWORD *)v72 = v71;
          v72 -= 16i64;
          v71 = *(_OWORD *)(v72 + v69);
        }
        if ( (v73 & 0xF) != 0 )
          *_RAX = v68;
        *(_OWORD *)v72 = v71;
        return;
      }
      if ( (unsigned int)dword_14003F098 < 3 )
      {
        if ( _R8 <= 0x800 || (dword_140040D0C & 2) == 0 )
        {
          v58 = _mm_loadu_si128(_RDX);
          v59 = _mm_loadu_si128((const __m128i *)((char *)_RDX + _R8 - 16));
          if ( _R8 > 0x80 )
          {
            v60 = ((unsigned __int8)_RCX & 0xF) - 16i64;
            _RCX = (__m128i *)((char *)_RCX - v60);
            _RDX = (const __m128i *)((char *)_RDX - v60);
            _R8 += v60;
            if ( _R8 > 0x80 )
            {
              do
              {
                v61 = _mm_loadu_si128(_RDX + 1);
                v62 = _mm_loadu_si128(_RDX + 2);
                v63 = _mm_loadu_si128(_RDX + 3);
                *_RCX = _mm_loadu_si128(_RDX);
                _RCX[1] = v61;
                _RCX[2] = v62;
                _RCX[3] = v63;
                v64 = _mm_loadu_si128(_RDX + 5);
                v65 = _mm_loadu_si128(_RDX + 6);
                v66 = _mm_loadu_si128(_RDX + 7);
                _RCX[4] = _mm_loadu_si128(_RDX + 4);
                _RCX[5] = v64;
                _RCX[6] = v65;
                _RCX[7] = v66;
                _RCX += 8;
                _RDX += 8;
                _R8 -= 128i64;
              }
              while ( _R8 >= 0x80 );
            }
          }
          v67 = (_R8 + 15) & 0xFFFFFFFFFFFFFFF0ui64;
          switch ( v67 >> 4 )
          {
            case 0ui64:
              goto LABEL_65;
            case 1ui64:
              goto LABEL_64;
            case 2ui64:
              goto LABEL_63;
            case 3ui64:
              goto LABEL_62;
            case 4ui64:
              goto LABEL_61;
            case 5ui64:
              goto LABEL_60;
            case 6ui64:
              goto LABEL_59;
            case 7ui64:
              goto LABEL_58;
            case 8ui64:
              *(__m128i *)((char *)&_RCX[-8] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 128));
LABEL_58:
              *(__m128i *)((char *)&_RCX[-7] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 112));
LABEL_59:
              *(__m128i *)((char *)&_RCX[-6] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 96));
LABEL_60:
              *(__m128i *)((char *)&_RCX[-5] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 80));
LABEL_61:
              *(__m128i *)((char *)&_RCX[-4] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 64));
LABEL_62:
              *(__m128i *)((char *)&_RCX[-3] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 48));
LABEL_63:
              *(__m128i *)((char *)&_RCX[-2] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 32));
LABEL_64:
              *(__m128i *)((char *)&_RCX[-1] + _R8) = v59;
LABEL_65:
              *_RAX = v58;
              break;
          }
          return;
        }
LABEL_78:
        sub_140029760(_RCX, _RDX, _R8);
        return;
      }
      if ( _R8 > 0x2000 && _R8 <= 0x180000 && (dword_140040D0C & 2) != 0 )
        goto LABEL_78;
      __asm
      {
        vmovdqu ymm0, ymmword ptr [rdx]
        vmovdqu ymm5, ymmword ptr [rdx+r8-20h]
      }
      if ( _R8 <= 0x100
        || (v25 = ((unsigned __int8)_RCX & 0x1F) - 32i64,
            _RCX = (__m128i *)((char *)_RCX - v25),
            _RDX = (const __m128i *)((char *)_RDX - v25),
            _R8 += v25,
            _R8 <= 0x100) )
      {
LABEL_30:
        _R9 = (_R8 + 31) & 0xFFFFFFFFFFFFFFE0ui64;
        switch ( _R9 >> 5 )
        {
          case 0ui64:
            goto LABEL_39;
          case 1ui64:
            goto LABEL_38;
          case 2ui64:
            goto LABEL_37;
          case 3ui64:
            goto LABEL_36;
          case 4ui64:
            goto LABEL_35;
          case 5ui64:
            goto LABEL_34;
          case 6ui64:
            goto LABEL_33;
          case 7ui64:
            goto LABEL_32;
          case 8ui64:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-100h]; jumptable 00000001400299E2 case 8
              vmovdqu ymmword ptr [rcx+r9-100h], ymm1
            }
LABEL_32:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-0E0h]; jumptable 00000001400299E2 case 7
              vmovdqu ymmword ptr [rcx+r9-0E0h], ymm1
            }
LABEL_33:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-0C0h]; jumptable 00000001400299E2 case 6
              vmovdqu ymmword ptr [rcx+r9-0C0h], ymm1
            }
LABEL_34:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-0A0h]; jumptable 00000001400299E2 case 5
              vmovdqu ymmword ptr [rcx+r9-0A0h], ymm1
            }
LABEL_35:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-80h]; jumptable 00000001400299E2 case 4
              vmovdqu ymmword ptr [rcx+r9-80h], ymm1
            }
LABEL_36:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-60h]; jumptable 00000001400299E2 case 3
              vmovdqu ymmword ptr [rcx+r9-60h], ymm1
            }
LABEL_37:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-40h]; jumptable 00000001400299E2 case 2
              vmovdqu ymmword ptr [rcx+r9-40h], ymm1
            }
LABEL_38:
            __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm5; jumptable 00000001400299E2 case 1 }
LABEL_39:
            __asm
            {
              vmovdqu ymmword ptr [rax], ymm0; jumptable 00000001400299E2 case 0
              vzeroupper
            }
            break;
        }
        return;
      }
      if ( _R8 <= 0x180000 )
      {
        do
        {
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx]
            vmovdqu ymm2, ymmword ptr [rdx+20h]
            vmovdqu ymm3, ymmword ptr [rdx+40h]
            vmovdqu ymm4, ymmword ptr [rdx+60h]
            vmovdqa ymmword ptr [rcx], ymm1
            vmovdqa ymmword ptr [rcx+20h], ymm2
            vmovdqa ymmword ptr [rcx+40h], ymm3
            vmovdqa ymmword ptr [rcx+60h], ymm4
            vmovdqu ymm1, ymmword ptr [rdx+80h]
            vmovdqu ymm2, ymmword ptr [rdx+0A0h]
            vmovdqu ymm3, ymmword ptr [rdx+0C0h]
            vmovdqu ymm4, ymmword ptr [rdx+0E0h]
            vmovdqa ymmword ptr [rcx+80h], ymm1
            vmovdqa ymmword ptr [rcx+0A0h], ymm2
            vmovdqa ymmword ptr [rcx+0C0h], ymm3
            vmovdqa ymmword ptr [rcx+0E0h], ymm4
          }
          _RCX += 16;
          _RDX += 16;
          _R8 -= 256i64;
        }
        while ( _R8 >= 0x100 );
        goto LABEL_30;
      }
      do
      {
        __asm
        {
          vmovdqu ymm1, ymmword ptr [rdx]
          vmovdqu ymm2, ymmword ptr [rdx+20h]
          vmovdqu ymm3, ymmword ptr [rdx+40h]
          vmovdqu ymm4, ymmword ptr [rdx+60h]
          vmovntdq ymmword ptr [rcx], ymm1
          vmovntdq ymmword ptr [rcx+20h], ymm2
          vmovntdq ymmword ptr [rcx+40h], ymm3
          vmovntdq ymmword ptr [rcx+60h], ymm4
          vmovdqu ymm1, ymmword ptr [rdx+80h]
          vmovdqu ymm2, ymmword ptr [rdx+0A0h]
          vmovdqu ymm3, ymmword ptr [rdx+0C0h]
          vmovdqu ymm4, ymmword ptr [rdx+0E0h]
          vmovntdq ymmword ptr [rcx+80h], ymm1
          vmovntdq ymmword ptr [rcx+0A0h], ymm2
          vmovntdq ymmword ptr [rcx+0C0h], ymm3
          vmovntdq ymmword ptr [rcx+0E0h], ymm4
        }
        _RCX += 16;
        _RDX += 16;
        _R8 -= 256i64;
      }
      while ( _R8 >= 0x100 );
      _R9 = (_R8 + 31) & 0xFFFFFFFFFFFFFFE0ui64;
      switch ( _R9 >> 5 )
      {
        case 0ui64:
          goto LABEL_50;
        case 1ui64:
          goto LABEL_49;
        case 2ui64:
          goto LABEL_48;
        case 3ui64:
          goto LABEL_47;
        case 4ui64:
          goto LABEL_46;
        case 5ui64:
          goto LABEL_45;
        case 6ui64:
          goto LABEL_44;
        case 7ui64:
          goto LABEL_43;
        case 8ui64:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-100h]; jumptable 0000000140029B12 case 8
            vmovntdq ymmword ptr [rcx+r9-100h], ymm1
          }
LABEL_43:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-0E0h]; jumptable 0000000140029B12 case 7
            vmovntdq ymmword ptr [rcx+r9-0E0h], ymm1
          }
LABEL_44:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-0C0h]; jumptable 0000000140029B12 case 6
            vmovntdq ymmword ptr [rcx+r9-0C0h], ymm1
          }
LABEL_45:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-0A0h]; jumptable 0000000140029B12 case 5
            vmovntdq ymmword ptr [rcx+r9-0A0h], ymm1
          }
LABEL_46:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-80h]; jumptable 0000000140029B12 case 4
            vmovntdq ymmword ptr [rcx+r9-80h], ymm1
          }
LABEL_47:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-60h]; jumptable 0000000140029B12 case 3
            vmovntdq ymmword ptr [rcx+r9-60h], ymm1
          }
LABEL_48:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-40h]; jumptable 0000000140029B12 case 2
            vmovntdq ymmword ptr [rcx+r9-40h], ymm1
          }
LABEL_49:
          __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm5; jumptable 0000000140029B12 case 1 }
LABEL_50:
          __asm { vmovdqu ymmword ptr [rax], ymm0; jumptable 0000000140029B12 case 0 }
          _mm_sfence();
          __asm { vzeroupper }
          break;
      }
      return;
  }
}


// --- Function: sub_140029E00 ---
__int64 __fastcall sub_140029E00(void *a1, char a2, unsigned __int64 a3, __int64 a4)
{
  memset(a1, a2, a3);
  return a4;
}


// --- Function: sub_140029E10 ---
_OWORD *__fastcall sub_140029E10(__int64 a1, unsigned __int8 a2, unsigned __int64 a3)
{
  _OWORD *result; // rax
  __int64 v6; // r11
  __m128i *v7; // rcx
  __m128i v8; // xmm0
  __int64 v10; // r9
  __int64 v15; // r9
  __m128i *v16; // rcx
  unsigned __int64 v17; // r8
  unsigned __int64 v18; // r9

  result = (_OWORD *)a1;
  v6 = 0x101010101010101i64 * a2;
  v7 = (__m128i *)(a3 + a1);
  switch ( a3 )
  {
    case 0ui64:
      return result;
    case 1ui64:
      goto LABEL_5;
    case 2ui64:
      goto LABEL_8;
    case 3ui64:
      goto LABEL_4;
    case 4ui64:
      goto LABEL_12;
    case 5ui64:
      goto LABEL_10;
    case 6ui64:
      goto LABEL_7;
    case 7ui64:
      goto LABEL_3;
    case 8ui64:
      v7[-1].m128i_i64[1] = v6;
      return result;
    case 9ui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 7) = v6;
      v7[-1].m128i_i8[15] = a2;
      return result;
    case 0xAui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 6) = v6;
      v7[-1].m128i_i16[7] = v6;
      return result;
    case 0xBui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 5) = v6;
      *(__int16 *)((char *)&v7[-1].m128i_i16[6] + 1) = v6;
      v7[-1].m128i_i8[15] = a2;
      return result;
    case 0xCui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 4) = v6;
LABEL_12:
      v7[-1].m128i_i32[3] = v6;
      return result;
    case 0xDui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 3) = v6;
LABEL_10:
      *(__int32 *)((char *)&v7[-1].m128i_i32[2] + 3) = v6;
      v7[-1].m128i_i8[15] = a2;
      return result;
    case 0xEui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 2) = v6;
LABEL_7:
      *(__int32 *)((char *)&v7[-1].m128i_i32[2] + 2) = v6;
LABEL_8:
      v7[-1].m128i_i16[7] = v6;
      return result;
    case 0xFui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 1) = v6;
LABEL_3:
      *(__int32 *)((char *)&v7[-1].m128i_i32[2] + 1) = v6;
LABEL_4:
      *(__int16 *)((char *)&v7[-1].m128i_i16[6] + 1) = v6;
LABEL_5:
      v7[-1].m128i_i8[15] = a2;
      return result;
    default:
      v8 = _mm_unpacklo_epi64((__m128i)(unsigned __int64)v6, (__m128i)(unsigned __int64)v6);
      if ( a3 <= 0x20 )
      {
        *v7 = v8;
        *(__m128i *)((char *)&v7[-1] + a3) = v8;
        return result;
      }
      if ( (unsigned int)dword_14003F098 < 3 )
      {
        if ( a3 <= qword_14003F0A0 || (dword_140040D0C & 2) == 0 )
        {
          v15 = ((unsigned __int8)v7 & 0xF) - 16i64;
          v16 = (__m128i *)((char *)v7 - v15);
          v17 = v15 + a3;
          if ( v17 > 0x80 )
          {
            do
            {
              *v16 = v8;
              v16[1] = v8;
              v16[2] = v8;
              v16[3] = v8;
              v16[4] = v8;
              v16[5] = v8;
              v16[6] = v8;
              v16[7] = v8;
              v16 += 8;
              v17 -= 128i64;
            }
            while ( v17 >= 0x80 );
          }
          v18 = (v17 + 15) & 0xFFFFFFFFFFFFFFF0ui64;
          switch ( v18 >> 4 )
          {
            case 0ui64:
              goto LABEL_60;
            case 1ui64:
              goto LABEL_59;
            case 2ui64:
              goto LABEL_58;
            case 3ui64:
              goto LABEL_57;
            case 4ui64:
              goto LABEL_56;
            case 5ui64:
              goto LABEL_55;
            case 6ui64:
              goto LABEL_54;
            case 7ui64:
              goto LABEL_53;
            case 8ui64:
              *(__m128i *)((char *)&v16[-8] + v18) = v8;
LABEL_53:
              *(__m128i *)((char *)&v16[-7] + v18) = v8;
LABEL_54:
              *(__m128i *)((char *)&v16[-6] + v18) = v8;
LABEL_55:
              *(__m128i *)((char *)&v16[-5] + v18) = v8;
LABEL_56:
              *(__m128i *)((char *)&v16[-4] + v18) = v8;
LABEL_57:
              *(__m128i *)((char *)&v16[-3] + v18) = v8;
LABEL_58:
              *(__m128i *)((char *)&v16[-2] + v18) = v8;
LABEL_59:
              *(__m128i *)((char *)&v16[-1] + v17) = v8;
LABEL_60:
              *result = v8;
              break;
          }
          return result;
        }
        return (_OWORD *)sub_140029E00(v7, a2, a3, a1);
      }
      if ( a3 > qword_14003F0A0 && a3 <= qword_14003F0A8 && (dword_140040D0C & 2) != 0 )
        return (_OWORD *)sub_140029E00(v7, a2, a3, a1);
      __asm { vinsertf128 ymm0, ymm0, xmm0, 1 }
      v10 = ((unsigned __int8)v7 & 0x1F) - 32i64;
      _RCX = &v7->m128i_i8[-v10];
      _R8 = v10 + a3;
      if ( _R8 <= 0x100 )
        goto LABEL_26;
      if ( _R8 <= qword_14003F0A8 )
      {
        do
        {
          __asm
          {
            vmovdqa ymmword ptr [rcx], ymm0
            vmovdqa ymmword ptr [rcx+20h], ymm0
            vmovdqa ymmword ptr [rcx+40h], ymm0
            vmovdqa ymmword ptr [rcx+60h], ymm0
            vmovdqa ymmword ptr [rcx+80h], ymm0
            vmovdqa ymmword ptr [rcx+0A0h], ymm0
            vmovdqa ymmword ptr [rcx+0C0h], ymm0
            vmovdqa ymmword ptr [rcx+0E0h], ymm0
          }
          _RCX += 256;
          _R8 -= 256i64;
        }
        while ( _R8 >= 0x100 );
LABEL_26:
        _R9 = (_R8 + 31) & 0xFFFFFFFFFFFFFFE0ui64;
        switch ( _R9 >> 5 )
        {
          case 0ui64:
            goto LABEL_35;
          case 1ui64:
            goto LABEL_34;
          case 2ui64:
            goto LABEL_33;
          case 3ui64:
            goto LABEL_32;
          case 4ui64:
            goto LABEL_31;
          case 5ui64:
            goto LABEL_30;
          case 6ui64:
            goto LABEL_29;
          case 7ui64:
            goto LABEL_28;
          case 8ui64:
            __asm { vmovdqu ymmword ptr [rcx+r9-100h], ymm0; jumptable 0000000140029FA4 case 8 }
LABEL_28:
            __asm { vmovdqu ymmword ptr [rcx+r9-0E0h], ymm0; jumptable 0000000140029FA4 case 7 }
LABEL_29:
            __asm { vmovdqu ymmword ptr [rcx+r9-0C0h], ymm0; jumptable 0000000140029FA4 case 6 }
LABEL_30:
            __asm { vmovdqu ymmword ptr [rcx+r9-0A0h], ymm0; jumptable 0000000140029FA4 case 5 }
LABEL_31:
            __asm { vmovdqu ymmword ptr [rcx+r9-80h], ymm0; jumptable 0000000140029FA4 case 4 }
LABEL_32:
            __asm { vmovdqu ymmword ptr [rcx+r9-60h], ymm0; jumptable 0000000140029FA4 case 3 }
LABEL_33:
            __asm { vmovdqu ymmword ptr [rcx+r9-40h], ymm0; jumptable 0000000140029FA4 case 2 }
LABEL_34:
            __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm0; jumptable 0000000140029FA4 case 1 }
LABEL_35:
            __asm
            {
              vmovdqu ymmword ptr [rax], ymm0; jumptable 0000000140029FA4 case 0
              vzeroupper
            }
            break;
        }
        return result;
      }
      do
      {
        __asm
        {
          vmovntdq ymmword ptr [rcx], ymm0
          vmovntdq ymmword ptr [rcx+20h], ymm0
          vmovntdq ymmword ptr [rcx+40h], ymm0
          vmovntdq ymmword ptr [rcx+60h], ymm0
          vmovntdq ymmword ptr [rcx+80h], ymm0
          vmovntdq ymmword ptr [rcx+0A0h], ymm0
          vmovntdq ymmword ptr [rcx+0C0h], ymm0
          vmovntdq ymmword ptr [rcx+0E0h], ymm0
        }
        _RCX += 256;
        _R8 -= 256i64;
      }
      while ( _R8 >= 0x100 );
      _R9 = (_R8 + 31) & 0xFFFFFFFFFFFFFFE0ui64;
      switch ( _R9 >> 5 )
      {
        case 0ui64:
          goto LABEL_46;
        case 1ui64:
          goto LABEL_45;
        case 2ui64:
          goto LABEL_44;
        case 3ui64:
          goto LABEL_43;
        case 4ui64:
          goto LABEL_42;
        case 5ui64:
          goto LABEL_41;
        case 6ui64:
          goto LABEL_40;
        case 7ui64:
          goto LABEL_39;
        case 8ui64:
          __asm { vmovntdq ymmword ptr [rcx+r9-100h], ymm0; jumptable 000000014002A064 case 8 }
LABEL_39:
          __asm { vmovntdq ymmword ptr [rcx+r9-0E0h], ymm0; jumptable 000000014002A064 case 7 }
LABEL_40:
          __asm { vmovntdq ymmword ptr [rcx+r9-0C0h], ymm0; jumptable 000000014002A064 case 6 }
LABEL_41:
          __asm { vmovntdq ymmword ptr [rcx+r9-0A0h], ymm0; jumptable 000000014002A064 case 5 }
LABEL_42:
          __asm { vmovntdq ymmword ptr [rcx+r9-80h], ymm0; jumptable 000000014002A064 case 4 }
LABEL_43:
          __asm { vmovntdq ymmword ptr [rcx+r9-60h], ymm0; jumptable 000000014002A064 case 3 }
LABEL_44:
          __asm { vmovntdq ymmword ptr [rcx+r9-40h], ymm0; jumptable 000000014002A064 case 2 }
LABEL_45:
          __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm0; jumptable 000000014002A064 case 1 }
LABEL_46:
          __asm { vmovdqu ymmword ptr [rax], ymm0; jumptable 000000014002A064 case 0 }
          _mm_sfence();
          __asm { vzeroupper }
          break;
      }
      return result;
  }
}


// --- Function: sub_14002A4F0 ---
__int64 __fastcall sub_14002A4F0(__int64 a1, __int64 a2)
{
  return sub_140009D20(*(LPVOID *)(a2 + 208));
}


// --- Function: sub_14002A654 ---
void __fastcall sub_14002A654(__int64 a1, __int64 a2)
{
  `eh vector destructor iterator'((void *)(a2 + 48), 0x20ui64, 0xCui64, (void (__stdcall *)(void *))sub_140005E60);
}


// --- Function: sub_14002A764 ---
void __fastcall sub_14002A764(__int64 a1, __int64 a2)
{
  `eh vector destructor iterator'((void *)(a2 + 48), 0x20ui64, 0x14ui64, (void (__stdcall *)(void *))sub_140005E60);
}


// --- Function: sub_14002A7A8 ---
__int64 sub_14002A7A8()
{
  return 0i64;
}


// --- Function: sub_14002A7C6 ---
__int64 sub_14002A7C6()
{
  return 0i64;
}


// --- Function: sub_14002A7E4 ---
void __fastcall sub_14002A7E4(__int64 a1, __int64 a2)
{
  sub_140005E60((void *)(a2 + 720));
}


// --- Function: sub_14002A8A4 ---
__int64 __fastcall sub_14002A8A4(__int64 a1, __int64 a2)
{
  __int64 v3; // rax

  v3 = (*(__int64 (__fastcall **)(_QWORD))(**(_QWORD **)(a2 + 384) + 8i64))(*(_QWORD *)(a2 + 384));
  sub_140001760((int)"Exception caught: %s\n", v3);
  sub_140001760(
    (int)"Failed to load binary! err=%d bin_status=%d\n",
    *(unsigned int *)(a2 + 416),
    *(unsigned int *)(a2 + 852));
  return 0i64;
}


// --- Function: sub_14002A918 ---
__int64 __fastcall sub_14002A918(__int64 a1, __int64 a2)
{
  __int64 v2; // rcx
  __int64 v3; // rax
  int v4; // edx
  int v5; // edx

  v2 = *(int *)(qword_140040980 + 4);
  v3 = *(_QWORD *)(a2 + 176);
  v4 = 4;
  if ( *(_QWORD *)(v2 + v3 + 72) )
    v4 = 0;
  v5 = (*(_DWORD *)(v2 + v3 + 16) | v4) & 0x13 | 4;
  *(_DWORD *)(v2 + v3 + 16) = v5;
  if ( (v5 & *(_DWORD *)(v2 + v3 + 20)) != 0 )
    sub_14000BCB8(0i64, 0i64);
  return 0i64;
}


// --- Function: sub_14002A9B8 ---
__int64 __fastcall sub_14002A9B8(__int64 a1, __int64 a2)
{
  __int64 v2; // rcx
  __int64 v3; // rax
  int v4; // edx
  int v5; // edx

  v2 = *(int *)(qword_140040980 + 4);
  v3 = *(_QWORD *)(a2 + 184);
  v4 = 4;
  if ( *(_QWORD *)(v2 + v3 + 72) )
    v4 = 0;
  v5 = (*(_DWORD *)(v2 + v3 + 16) | v4) & 0x13 | 4;
  *(_DWORD *)(v2 + v3 + 16) = v5;
  if ( (v5 & *(_DWORD *)(v2 + v3 + 20)) != 0 )
    sub_14000BCB8(0i64, 0i64);
  return 0i64;
}


// --- Function: sub_14002AA3C ---
__int64 __fastcall sub_14002AA3C(__int64 a1, __int64 a2)
{
  __int64 v2; // rdx
  __int64 v3; // rcx
  int v4; // eax
  int v5; // eax

  v2 = *(_QWORD *)(a2 + 40);
  v3 = *(int *)(*(_QWORD *)v2 + 4i64);
  v4 = 4;
  if ( *(_QWORD *)(v3 + v2 + 72) )
    v4 = 0;
  v5 = (*(_DWORD *)(v3 + v2 + 16) | v4) & 0x13 | 4;
  *(_DWORD *)(v3 + v2 + 16) = v5;
  if ( (v5 & *(_DWORD *)(v3 + v2 + 20)) != 0 )
    sub_14000BCB8(0i64, 0i64);
  return 0i64;
}


// --- Function: sub_14002AAB8 ---
__int64 __fastcall sub_14002AAB8(__int64 a1, __int64 a2)
{
  __int64 v2; // rdx
  __int64 v3; // rcx
  int v4; // eax
  int v5; // eax

  v2 = *(_QWORD *)(a2 + 128);
  v3 = *(int *)(*(_QWORD *)v2 + 4i64);
  v4 = 4;
  if ( *(_QWORD *)(v3 + v2 + 72) )
    v4 = 0;
  v5 = (*(_DWORD *)(v3 + v2 + 16) | v4) & 0x13 | 4;
  *(_DWORD *)(v3 + v2 + 16) = v5;
  if ( (v5 & *(_DWORD *)(v3 + v2 + 20)) != 0 )
    sub_14000BCB8(0i64, 0i64);
  return 0i64;
}


// --- Function: sub_14002AB92 ---
__int64 __fastcall sub_14002AB92(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 72) & 1;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 72) &= ~1u;
    return unknown_libname_7(*(_QWORD *)(a2 + 48) + 16i64);
  }
  return result;
}


// --- Function: sub_14002ABDC ---
void __fastcall sub_14002ABDC(__int64 a1, __int64 a2)
{
  sub_140005E60((void *)(a2 + 104));
}


// --- Function: sub_14002AC14 ---
__int64 __fastcall sub_14002AC14(__int64 a1, __int64 a2)
{
  __int64 v4; // rbx

  *(_QWORD *)(a2 + 48) = a1;
  *(_QWORD *)(a2 + 40) = **(_QWORD **)(a2 + 48);
  if ( **(_DWORD **)(a2 + 40) == -529697949 )
  {
    *(_QWORD *)_current_exception() = *(_QWORD *)(a2 + 40);
    v4 = *(_QWORD *)(*(_QWORD *)(a2 + 48) + 8i64);
    *(_QWORD *)_current_exception_context() = v4;
    sub_140015F6C();
  }
  *(_DWORD *)(a2 + 32) = 0;
  return *(unsigned int *)(a2 + 32);
}


// --- Function: sub_14002AC87 ---
__int64 __fastcall sub_14002AC87(int **a1)
{
  return sub_140015F8C(**a1, (__int64)a1);
}


// --- Function: sub_14002ACA5 ---
__int64 __fastcall sub_14002ACA5(__int64 a1, __int64 a2)
{
  struct _xDISPATCHER_CONTEXT *v3; // rdi
  __int64 ImageBase; // rbx
  __int64 v5; // rbx

  *(_QWORD *)(a2 + 72) = a1;
  *(_QWORD *)(sub_14000C014() + 112) = *(_QWORD *)(a2 + 112);
  v3 = *(struct _xDISPATCHER_CONTEXT **)(a2 + 136);
  ImageBase = v3->ImageBase;
  *(_QWORD *)(sub_14000C014() + 96) = ImageBase;
  v5 = *(_QWORD *)(**(_QWORD **)(a2 + 72) + 56i64);
  *(_QWORD *)(sub_14000C014() + 104) = v5;
  sub_14000E1AC(
    **(struct EHExceptionRecord ***)(a2 + 72),
    *(unsigned __int64 **)(a2 + 120),
    *(struct _CONTEXT **)(a2 + 128),
    v3,
    *(struct _s_FuncInfo **)(a2 + 144),
    0,
    0i64,
    1);
  *(_QWORD *)(sub_14000C014() + 112) = 0i64;
  *(_DWORD *)(a2 + 64) = 1;
  *(_DWORD *)(a2 + 68) = 1;
  return *(unsigned int *)(a2 + 68);
}


// --- Function: sub_14002AD4C ---
__int64 __fastcall sub_14002AD4C(__int64 a1, __int64 a2)
{
  struct _xDISPATCHER_CONTEXT *v3; // rdi
  __int64 ImageBase; // rbx
  __int64 v5; // rbx

  *(_QWORD *)(a2 + 72) = a1;
  *(_QWORD *)(sub_14000C014() + 112) = *(_QWORD *)(a2 + 112);
  v3 = *(struct _xDISPATCHER_CONTEXT **)(a2 + 136);
  ImageBase = v3->ImageBase;
  *(_QWORD *)(sub_14000C014() + 96) = ImageBase;
  v5 = *(_QWORD *)(**(_QWORD **)(a2 + 72) + 56i64);
  *(_QWORD *)(sub_14000C014() + 104) = v5;
  *(_DWORD *)(sub_14000C014() + 120) = *(_DWORD *)(a2 + 168);
  sub_14000E1B4(
    **(struct EHExceptionRecord ***)(a2 + 72),
    *(unsigned __int64 **)(a2 + 120),
    *(_QWORD *)(a2 + 128),
    v3,
    *(struct FH4::FuncInfo4 **)(a2 + 144),
    0,
    0i64,
    1);
  *(_QWORD *)(sub_14000C014() + 112) = 0i64;
  *(_DWORD *)(a2 + 64) = 1;
  *(_DWORD *)(a2 + 68) = 1;
  return *(unsigned int *)(a2 + 68);
}


// --- Function: sub_14002AE01 ---
__int64 __fastcall sub_14002AE01(__int64 a1, __int64 a2)
{
  __int64 v3; // rbx

  *(_QWORD *)(a2 + 48) = a1;
  if ( *(_BYTE *)(a2 + 88) )
  {
    *(_QWORD *)(a2 + 40) = **(_QWORD **)(a2 + 48);
    if ( **(_DWORD **)(a2 + 40) == -529697949
      && *(_DWORD *)(*(_QWORD *)(a2 + 40) + 24i64) == 4
      && (*(_DWORD *)(*(_QWORD *)(a2 + 40) + 32i64) == 429065504
       || *(_DWORD *)(*(_QWORD *)(a2 + 40) + 32i64) == 429065505
       || *(_DWORD *)(*(_QWORD *)(a2 + 40) + 32i64) == 429065506) )
    {
      *(_QWORD *)(sub_14000C014() + 32) = *(_QWORD *)(a2 + 40);
      v3 = *(_QWORD *)(*(_QWORD *)(a2 + 48) + 8i64);
      *(_QWORD *)(sub_14000C014() + 40) = v3;
      sub_140015F6C();
    }
  }
  *(_DWORD *)(a2 + 32) = 0;
  return *(unsigned int *)(a2 + 32);
}


// --- Function: sub_14002AE93 ---
__int64 sub_14002AE93()
{
  __int64 result; // rax

  result = sub_14000C014();
  *(_DWORD *)(result + 120) = -2;
  return result;
}


// --- Function: sub_14002AEAF ---
__int64 __fastcall sub_14002AEAF(__int64 *a1, __int64 a2)
{
  return sub_14000E97C(a1, *(_QWORD *)(a2 + 184), (_DWORD *)(a2 + 32));
}


// --- Function: sub_14002AED0 ---
__int64 __fastcall sub_14002AED0(__int64 a1, __int64 a2)
{
  __int64 v3; // rbx
  __int64 result; // rax

  FindAndUnlinkFrame(*(_QWORD *)(a2 + 56));
  if ( !*(_DWORD *)(a2 + 32) )
  {
    v3 = *(_QWORD *)(a2 + 184);
    if ( *(_DWORD *)v3 == -529697949
      && *(_DWORD *)(v3 + 24) == 4
      && (*(_DWORD *)(v3 + 32) == 429065504 || *(_DWORD *)(v3 + 32) == 429065505 || *(_DWORD *)(v3 + 32) == 429065506) )
    {
      if ( (unsigned int)IsExceptionObjectToBeDestroyed(*(_QWORD *)(v3 + 40)) )
        sub_14000BB50(v3);
    }
  }
  *(_QWORD *)(sub_14000C014() + 32) = *(_QWORD *)(a2 + 192);
  result = sub_14000C014();
  *(_QWORD *)(result + 40) = *(_QWORD *)(a2 + 64);
  return result;
}


// --- Function: sub_14002AF56 ---
__int64 __fastcall sub_14002AF56(struct _EXCEPTION_POINTERS *a1, __int64 a2)
{
  return ExFilterRethrowFH4(a1, *(struct EHExceptionRecord **)(a2 + 216), *(_DWORD *)(a2 + 200), (int *)(a2 + 32));
}


// --- Function: sub_14002AF7E ---
__int64 __fastcall sub_14002AF7E(__int64 a1, __int64 a2)
{
  __int64 v3; // rbx
  __int64 result; // rax

  FindAndUnlinkFrame(*(_QWORD *)(a2 + 64));
  if ( !*(_DWORD *)(a2 + 32) )
  {
    v3 = *(_QWORD *)(a2 + 216);
    if ( *(_DWORD *)v3 == -529697949
      && *(_DWORD *)(v3 + 24) == 4
      && (*(_DWORD *)(v3 + 32) == 429065504 || *(_DWORD *)(v3 + 32) == 429065505 || *(_DWORD *)(v3 + 32) == 429065506) )
    {
      if ( (unsigned int)IsExceptionObjectToBeDestroyed(*(_QWORD *)(v3 + 40)) )
        sub_14000BB50(v3);
    }
  }
  *(_QWORD *)(sub_14000C014() + 32) = *(_QWORD *)(a2 + 48);
  *(_QWORD *)(sub_14000C014() + 40) = *(_QWORD *)(a2 + 72);
  result = sub_14000C014();
  *(_DWORD *)(result + 120) = *(_DWORD *)(a2 + 192);
  return result;
}


// --- Function: sub_14002B09C ---
__int64 __fastcall sub_14002B09C(__int64 a1, __int64 a2)
{
  return _vcrt_unlock(**(unsigned int **)(a2 + 72));
}


// --- Function: sub_14002B0B6 ---
void __fastcall sub_14002B0B6(__int64 a1, __int64 a2)
{
  unlock_file(*(FILE **)(a2 + 64));
}


// --- Function: sub_14002B0CE ---
__int64 __fastcall sub_14002B0CE(__int64 a1, __int64 a2)
{
  return _vcrt_unlock(**(unsigned int **)(a2 + 152));
}


// --- Function: sub_14002B17C ---
__int64 __fastcall sub_14002B17C(int **a1, __int64 a2)
{
  int v2; // ecx

  *(_QWORD *)(a2 + 40) = a1;
  v2 = **a1;
  *(_DWORD *)(a2 + 36) = v2;
  *(_DWORD *)(a2 + 32) = v2 == -529697949;
  return *(unsigned int *)(a2 + 32);
}


// --- Function: sub_14002B1A9 ---
__int64 __fastcall sub_14002B1A9(__int64 a1, __int64 a2)
{
  return _vcrt_unlock(**(unsigned int **)(a2 + 88));
}


// --- Function: sub_14002B1C3 ---
__int64 __fastcall sub_14002B1C3(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_QWORD *)(a2 + 72);
  *(_DWORD *)(**(_QWORD **)result + 936i64) &= ~0x10u;
  return result;
}


// --- Function: sub_14002B216 ---
void __fastcall sub_14002B216(__int64 a1, __int64 a2)
{
  sub_14002224C(**(_DWORD **)(a2 + 72));
}


// --- Function: sub_14002B230 ---
void __fastcall sub_14002B230(__int64 a1, __int64 a2)
{
  sub_14002224C(*(_DWORD *)(a2 + 96));
}


// --- Function: sub_14002B260 ---
_BOOL8 __fastcall sub_14002B260(int **a1, __int64 a2)
{
  int v2; // ecx

  *(_QWORD *)(a2 + 16) = a1;
  v2 = **a1;
  *(_DWORD *)(a2 + 8) = v2;
  return v2 == -1073741819 || v2 == -1073741795;
}


// --- Function: sub_14002B2AE ---
__int64 __fastcall sub_14002B2AE(__int64 a1, __int64 a2)
{
  return _vcrt_unlock(**(unsigned int **)(a2 + 104));
}


// --- Function: sub_14002B300 ---
_BOOL8 __fastcall sub_14002B300(int **a1)
{
  int v1; // ecx

  v1 = **a1;
  return v1 == -1073741819 || v1 == -1073741795;
}


// --- Function: sub_14002B350 ---
void __fastcall sub_14002B350()
{
  sub_140006760(&qword_140041E50);
}


// --- Function: sub_14002B360 ---
void __fastcall sub_14002B360()
{
  sub_140006760(&qword_140041E68);
}


// --- Function: sub_14002B36C ---
void __fastcall sub_14002B36C()
{
  unknown_libname_6(&unk_1400407B0);
}


// --- Function: sub_14002B378 ---
void __fastcall sub_14002B378()
{
  __int64 v0; // rcx
  void (__fastcall ***v1)(_QWORD, __int64); // rax
  void *v2; // rbx

  while ( 1 )
  {
    v2 = lpMem;
    if ( !lpMem )
      break;
    v0 = *((_QWORD *)lpMem + 1);
    lpMem = *(LPVOID *)lpMem;
    v1 = (void (__fastcall ***)(_QWORD, __int64))(*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v0 + 16i64))(v0);
    if ( v1 )
      (**v1)(v1, 1i64);
    sub_140012D00(v2);
  }
}


// --- Function: sub_14002B410 ---
void __fastcall sub_14002B410()
{
  *(__int64 *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4)) = (__int64)&std::ostream::`vftable';
  *(_DWORD *)((char *)&qword_140040980 + *(int *)(qword_140040980 + 4) - 4) = *(_DWORD *)(qword_140040980 + 4) - 16;
  qword_140040990[0] = (__int64)&std::ios_base::`vftable';
  sub_1400098DC((std::ios_base *)qword_140040990);
}


// --- Function: sub_14002B464 ---
void __fastcall sub_14002B464()
{
  sub_140007F54((__int64)&qword_1400409F0);
}


// --- Function: sub_14002B470 ---
void __fastcall sub_14002B470()
{
  unknown_libname_6(&unk_140040970);
}


// --- Function: sub_14002B4BC ---
void __fastcall sub_14002B4BC()
{
  unknown_libname_6(&unk_140040B00);
}


