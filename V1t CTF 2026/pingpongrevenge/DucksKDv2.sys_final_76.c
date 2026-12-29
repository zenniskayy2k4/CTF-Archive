// --- Function: DriverEntry ---
NTSTATUS __stdcall DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
  NTSTATUS result; // eax
  int v4; // edi
  struct _UNICODE_STRING DeviceName; // [rsp+40h] [rbp-28h] BYREF
  struct _UNICODE_STRING SymbolicLinkName; // [rsp+50h] [rbp-18h] BYREF

  *(_DWORD *)&DeviceName.Length = 2359330;
  DeviceName.Buffer = L"\\Device\\DucksKDv2";
  *(_DWORD *)&SymbolicLinkName.Length = 2883626;
  SymbolicLinkName.Buffer = L"\\DosDevices\\DucksKDv2";
  sub_1400036C0(&unk_140005050, 0i64, 2560i64);
  KeInitializeSpinLock(&SpinLock);
  result = IoCreateDevice(DriverObject, 0, &DeviceName, 0x22u, 0x100u, 0, &DeviceObject);
  if ( result >= 0 )
  {
    v4 = IoCreateSymbolicLink(&SymbolicLinkName, &DeviceName);
    if ( v4 >= 0 )
    {
      DriverObject->MajorFunction[0] = (PDRIVER_DISPATCH)&sub_140001190;
      DriverObject->MajorFunction[2] = (PDRIVER_DISPATCH)&sub_140001130;
      DriverObject->MajorFunction[14] = (PDRIVER_DISPATCH)&sub_1400011C0;
      DriverObject->DriverUnload = (PDRIVER_UNLOAD)sub_140001350;
      DeviceObject->Flags |= 4u;
      DeviceObject->Flags &= ~0x80u;
      return 0;
    }
    else
    {
      IoDeleteDevice(DeviceObject);
      result = v4;
      DeviceObject = 0i64;
    }
  }
  return result;
}


// --- Function: sub_140001130 ---
__int64 __fastcall sub_140001130(__int64 a1, IRP *a2)
{
  KIRQL v3; // bl
  HANDLE CurrentProcessId; // rax

  v3 = KeAcquireSpinLockRaiseToDpc(&SpinLock);
  CurrentProcessId = PsGetCurrentProcessId();
  sub_140003120(CurrentProcessId);
  KeReleaseSpinLock(&SpinLock, v3);
  a2->IoStatus.Status = 0;
  a2->IoStatus.Information = 0i64;
  IofCompleteRequest(a2, 0);
  return 0i64;
}


// --- Function: sub_140001190 ---
__int64 __fastcall sub_140001190(__int64 a1, IRP *a2)
{
  a2->IoStatus.Status = 0;
  a2->IoStatus.Information = 0i64;
  IofCompleteRequest(a2, 0);
  return 0i64;
}


// --- Function: sub_1400011C0 ---
__int64 __fastcall sub_1400011C0(__int64 a1, IRP *a2)
{
  struct _IO_STACK_LOCATION *CurrentStackLocation; // rax
  unsigned int v4; // ebx
  DWORD LowPart; // ecx
  unsigned int Options; // ebp
  unsigned int Length; // esi
  unsigned int v8; // eax
  ULONG v9; // er15
  BOOL v10; // er14
  HANDLE CurrentProcessId; // r12
  struct _IRP *MasterIrp; // rbx
  __int64 v13; // rax
  KIRQL v14; // r11
  ULONG_PTR v16; // [rsp+58h] [rbp+10h] BYREF

  CurrentStackLocation = a2->Tail.Overlay.CurrentStackLocation;
  v4 = -1073741808;
  v16 = 0i64;
  LowPart = CurrentStackLocation->Parameters.Read.ByteOffset.LowPart;
  Options = CurrentStackLocation->Parameters.Create.Options;
  Length = CurrentStackLocation->Parameters.Read.Length;
  switch ( LowPart )
  {
    case 0x222480u:
      v8 = sub_140001730(a2, Options, Length, &v16);
LABEL_16:
      v4 = v8;
      break;
    case 0x222484u:
      v8 = sub_1400019A0(a2, Options, Length, &v16);
      goto LABEL_16;
    case 0x222488u:
      v9 = 0;
      v10 = 1;
      CurrentProcessId = PsGetCurrentProcessId();
      if ( Options < 0x18 || Length < 0x18 )
      {
        v4 = -1073741789;
      }
      else
      {
        MasterIrp = a2->AssociatedIrp.MasterIrp;
        if ( *(_DWORD *)&MasterIrp->Type == 1146443314 )
        {
          KeAcquireSpinLockRaiseToDpc(&SpinLock);
          v13 = sub_140001470(CurrentProcessId, MasterIrp->MdlAddress);
          if ( v13 )
          {
            v9 = *(_DWORD *)(v13 + 72);
            v10 = *(_BYTE *)(v13 + 76) != 0;
          }
          KeReleaseSpinLock(&SpinLock, v14);
          MasterIrp->Flags = v9;
          *(&MasterIrp->Flags + 1) = v10;
          *(_DWORD *)&MasterIrp->Type = 1146443314;
          v4 = 0;
          v16 = 24i64;
        }
        else
        {
          v4 = -1073741790;
        }
      }
      break;
    case 0x22248Cu:
      v8 = sub_1400014C0(a2, Options, Length, &v16);
      goto LABEL_16;
  }
  a2->IoStatus.Information = v16;
  a2->IoStatus.Status = v4;
  IofCompleteRequest(a2, 0);
  return v4;
}


// --- Function: sub_140001350 ---
void sub_140001350()
{
  struct _UNICODE_STRING SymbolicLinkName; // [rsp+20h] [rbp-18h] BYREF

  *(_DWORD *)&SymbolicLinkName.Length = 2883626;
  SymbolicLinkName.Buffer = L"\\DosDevices\\DucksKDv2";
  IoDeleteSymbolicLink(&SymbolicLinkName);
  if ( DeviceObject )
    IoDeleteDevice(DeviceObject);
}


// --- Function: sub_140001390 ---
__int64 __fastcall sub_140001390(__int64 a1, __int64 a2, int a3)
{
  int v3; // er10
  __int64 v6; // rax
  __int64 result; // rax
  int v8; // [rsp+20h] [rbp-78h] BYREF
  _QWORD v9[10]; // [rsp+30h] [rbp-68h] BYREF
  __int64 v10; // [rsp+80h] [rbp-18h] BYREF

  v3 = *(unsigned __int8 *)(a2 + 4);
  v10 = *(_QWORD *)(a1 + 8);
  LOBYTE(v8) = v3;
  v9[0] = &v8;
  v9[1] = 1i64;
  v9[2] = a2 + 24;
  v9[3] = 16i64;
  v9[4] = a2 + 40;
  v6 = *(unsigned int *)(a2 + 8);
  v9[7] = 8i64;
  if ( (unsigned int)v6 > 0x10 )
    v6 = 0i64;
  v9[9] = 64i64;
  v9[5] = v6;
  LOBYTE(v3) = v3 & 0xF;
  v9[6] = &v10;
  v9[8] = &unk_140004420;
  result = sub_140002C90((unsigned int)(v3 - 48), v9, 5i64, a2 + 72, v8);
  *(_DWORD *)(a2 + 88) = 1347374660;
  *(_DWORD *)(a2 + 92) = a3;
  return result;
}


// --- Function: sub_140001470 ---
char *__fastcall sub_140001470(__int64 a1, __int64 a2)
{
  int v2; // er8
  char *v3; // rax

  v2 = 0;
  v3 = (char *)&unk_140005050;
  while ( !v3[77] || *(_QWORD *)v3 != a1 || *((_QWORD *)v3 + 1) != a2 )
  {
    ++v2;
    v3 += 80;
    if ( (__int64)v3 >= (__int64)&SpinLock )
      return 0i64;
  }
  return (char *)&unk_140005050 + 80 * v2;
}


// --- Function: sub_1400014C0 ---
__int64 __fastcall sub_1400014C0(__int64 a1, unsigned int a2, unsigned int a3, _QWORD *a4)
{
  HANDLE CurrentProcessId; // r15
  __int64 v9; // rbx
  __int128 *v10; // rax
  KIRQL v11; // r11
  __int64 result; // rax
  __int64 v13; // rcx
  __int64 v14; // rcx
  __int64 *v15; // rax
  __int64 v16[8]; // [rsp+30h] [rbp-89h] BYREF
  __int128 v17; // [rsp+70h] [rbp-49h]
  __int128 v18; // [rsp+80h] [rbp-39h]
  __int128 v19; // [rsp+90h] [rbp-29h]
  __int128 v20; // [rsp+A0h] [rbp-19h] BYREF
  __int128 v21; // [rsp+B0h] [rbp-9h]
  __int64 v22; // [rsp+C0h] [rbp+7h] BYREF
  __int64 v23; // [rsp+E0h] [rbp+27h] BYREF

  CurrentProcessId = PsGetCurrentProcessId();
  if ( a2 < 0x68 || a3 < 0x68 )
    return 3221225507i64;
  v9 = *(_QWORD *)(a1 + 24);
  if ( *(_DWORD *)v9 != 1146443314 )
    return 3221225506i64;
  KeAcquireSpinLockRaiseToDpc(&SpinLock);
  v10 = (__int128 *)sub_140001470((__int64)CurrentProcessId, *(_QWORD *)(v9 + 8));
  if ( !v10 )
  {
    KeReleaseSpinLock(&SpinLock, v11);
    return 3221225506i64;
  }
  v17 = *v10;
  v18 = v10[1];
  v19 = v10[2];
  v20 = v10[3];
  v21 = v10[4];
  KeReleaseSpinLock(&SpinLock, v11);
  if ( DWORD2(v21) != 5
    || BYTE12(v21)
    || (v13 = BYTE8(v20),
        (unsigned __int8)(*(_BYTE *)(v9 + 17) ^ BYTE9(v20)) | (unsigned __int8)(*(_BYTE *)(v9 + 18) ^ BYTE10(v20) | *(_BYTE *)(v9 + 19) ^ BYTE11(v20) | *(_BYTE *)(v9 + 20) ^ BYTE12(v20) | *(_BYTE *)(v9 + 21) ^ BYTE13(v20) | *(_BYTE *)(v9 + 22) ^ BYTE14(v20) | *(_BYTE *)(v9 + 23) ^ HIBYTE(v20) | *(_BYTE *)(v9 + 24) ^ v21 | *(_BYTE *)(v9 + 25) ^ BYTE1(v21) | *(_BYTE *)(v9 + 26) ^ BYTE2(v21) | *(_BYTE *)(v9 + 27) ^ BYTE3(v21) | *(_BYTE *)(v9 + 28) ^ BYTE4(v21) | *(_BYTE *)(v9 + 29) ^ BYTE5(v21) | *(_BYTE *)(v9 + 30) ^ BYTE6(v21) | *(_BYTE *)(v9 + 31) ^ BYTE7(v21) | *(_BYTE *)(v9 + 16) ^ BYTE8(v20))) )
  {
    v23 = *((_QWORD *)&v17 + 1);
    v16[1] = 8i64;
    v16[0] = (__int64)&v23;
    v16[3] = 16i64;
    v16[2] = (__int64)&v20 + 8;
    LOBYTE(v13) = -28;
    v16[5] = 40i64;
    v16[4] = (__int64)&unk_140004460;
    v16[6] = v9 + 16;
    v16[7] = 16i64;
    sub_140002C90(v13, v16, 4i64, v9 + 32);
    *(_DWORD *)(v9 + 96) = 9;
    result = 0i64;
    *(_DWORD *)(v9 + 100) = 1347374660;
    *a4 = 104i64;
  }
  else
  {
    LODWORD(v22) = 341223697;
    *(_OWORD *)(v9 + 32) = 0i64;
    HIDWORD(v22) = 1702857587;
    v14 = 25i64;
    *(_OWORD *)(v9 + 48) = 0i64;
    v15 = &v22;
    *(_OWORD *)(v9 + 64) = 0i64;
    *(_OWORD *)(v9 + 80) = 0i64;
    *(_DWORD *)(v9 + 96) = 9;
    *(_QWORD *)(v9 + 32) = v22;
    *(_BYTE *)(v9 + 40) = -77;
    *(_DWORD *)(v9 + 100) = 1364541763;
    do
    {
      *(_BYTE *)v15 = 0;
      v15 = (__int64 *)((char *)v15 + 1);
      --v14;
    }
    while ( v14 );
    *a4 = 104i64;
    return 0i64;
  }
  return result;
}


// --- Function: sub_140001730 ---
__int64 __fastcall sub_140001730(__int64 a1, unsigned int a2, unsigned int a3, _QWORD *a4)
{
  HANDLE CurrentProcessId; // rax
  HANDLE v9; // rdi
  __int64 v10; // rbp
  __int64 result; // rax
  KIRQL v12; // al
  int v13; // edx
  KIRQL v14; // r14
  HANDLE *v15; // rcx
  int v16; // ecx
  _BYTE *v17; // rax
  char *v18; // rsi
  __int64 v19; // rcx
  __int64 v20; // rdx
  __int64 v21; // rcx
  __int128 v22; // xmm0
  __int64 v23[8]; // [rsp+20h] [rbp-88h] BYREF
  __int64 v24; // [rsp+60h] [rbp-48h] BYREF
  __int64 v25; // [rsp+68h] [rbp-40h] BYREF

  CurrentProcessId = PsGetCurrentProcessId();
  v9 = CurrentProcessId;
  v24 = 0i64;
  if ( a2 < 0x40 || a3 < 0x40 )
    return 3221225507i64;
  v10 = *(_QWORD *)(a1 + 24);
  if ( *(_DWORD *)v10 != 1146443314 || *(_DWORD *)(v10 + 4) != 0x20000 || !*(_QWORD *)(v10 + 8) )
    return 3221225506i64;
  result = sub_140001FB0(CurrentProcessId, &v24);
  if ( (int)result >= 0 )
  {
    v12 = KeAcquireSpinLockRaiseToDpc(&SpinLock);
    v13 = 0;
    v14 = v12;
    v15 = (HANDLE *)&unk_140005050;
    do
    {
      if ( *((_BYTE *)v15 + 77) && *v15 == v9 )
      {
        v18 = (char *)&unk_140005050 + 80 * v13;
        goto LABEL_17;
      }
      ++v13;
      v15 += 10;
    }
    while ( (__int64)v15 < (__int64)&SpinLock );
    v16 = 0;
    v17 = &unk_14000509D;
    while ( *v17 )
    {
      ++v16;
      v17 += 80;
      if ( (__int64)v17 >= (__int64)&unk_140005A9D )
        goto LABEL_18;
    }
    v18 = (char *)&unk_140005050 + 80 * v16;
    *((_QWORD *)v18 + 1) = 0i64;
    *((_QWORD *)v18 + 2) = 0i64;
    *((_QWORD *)v18 + 3) = 0i64;
    *((_QWORD *)v18 + 4) = 0i64;
    *((_QWORD *)v18 + 5) = 0i64;
    *((_QWORD *)v18 + 6) = 0i64;
    *((_QWORD *)v18 + 7) = 0i64;
    *((_QWORD *)v18 + 8) = 0i64;
    *((_QWORD *)v18 + 9) = 0i64;
    *(_QWORD *)v18 = v9;
    v18[77] = 1;
LABEL_17:
    if ( v18 )
    {
      v19 = *(_QWORD *)(v10 + 8);
      v20 = v24;
      *((_QWORD *)v18 + 1) = v19;
      *((_QWORD *)v18 + 2) = v20;
      *(_OWORD *)(v18 + 24) = *(_OWORD *)(v10 + 16);
      sub_140002810(v19, v20, v18 + 40);
      v24 = *((_QWORD *)v18 + 1);
      v25 = *((_QWORD *)v18 + 2);
      LOBYTE(v21) = 33;
      v23[1] = 8i64;
      v23[0] = (__int64)&v24;
      v23[6] = (__int64)&v25;
      v23[2] = (__int64)(v18 + 24);
      v23[3] = 16i64;
      v23[4] = (__int64)(v18 + 40);
      v23[5] = 16i64;
      v23[7] = 8i64;
      sub_140002C90(v21, v23, 4i64, v18 + 56);
      v22 = *(_OWORD *)(v18 + 40);
      *((_DWORD *)v18 + 18) = 0;
      v18[76] = 0;
      *(_OWORD *)(v10 + 32) = v22;
      *(_QWORD *)(v10 + 48) = *((_QWORD *)v18 + 2);
      *(_DWORD *)(v10 + 56) = 1364541763;
      KeReleaseSpinLock(&SpinLock, v14);
      result = 0i64;
      *a4 = 64i64;
    }
    else
    {
LABEL_18:
      KeReleaseSpinLock(&SpinLock, v14);
      return 3221225626i64;
    }
  }
  return result;
}


// --- Function: sub_1400019A0 ---
__int64 __fastcall sub_1400019A0(__int64 a1, unsigned int a2, unsigned int a3, _QWORD *a4)
{
  HANDLE CurrentProcessId; // r14
  __int64 v9; // rbx
  char *v10; // rax
  KIRQL v11; // r11
  __int64 result; // rax
  __int64 v13; // rcx
  char v14; // cl
  __int64 v15; // rsi
  char v16; // cl
  __m128 v17; // xmm1
  __m128 v18; // xmm1
  __m128 v19; // xmm1
  __m128 v20; // xmm1
  __int64 v21; // rcx
  int v22; // edi
  __int64 v23; // rcx
  __m128i *v24; // rax
  char v25; // cl
  char *v26; // rax
  KIRQL v27; // r11
  char *v28; // rcx
  int v29; // eax
  __int128 v30; // xmm0
  int v31; // eax
  char *v32; // rax
  KIRQL v33; // r11
  char *v34; // rax
  __int64 v35; // rcx
  __int64 v36; // rcx
  char *v37; // rax
  __int64 v38; // rcx
  __m128i *v39; // rax
  char *v40; // rax
  char *v41; // rax
  KIRQL v42; // r11
  char v43[16]; // [rsp+20h] [rbp-E0h] BYREF
  char *v44; // [rsp+30h] [rbp-D0h] BYREF
  __int64 v45; // [rsp+38h] [rbp-C8h]
  char *v46; // [rsp+40h] [rbp-C0h]
  __int64 v47; // [rsp+48h] [rbp-B8h]
  __int64 *v48; // [rsp+50h] [rbp-B0h]
  __int64 v49; // [rsp+58h] [rbp-A8h]
  __m128i *v50; // [rsp+60h] [rbp-A0h]
  __int64 v51; // [rsp+68h] [rbp-98h]
  char *v52; // [rsp+70h] [rbp-90h]
  __int64 v53; // [rsp+78h] [rbp-88h]
  __int64 v54; // [rsp+80h] [rbp-80h]
  __int64 v55; // [rsp+88h] [rbp-78h]
  char v56[16]; // [rsp+90h] [rbp-70h] BYREF
  char v57; // [rsp+A0h] [rbp-60h] BYREF
  char v58[16]; // [rsp+B0h] [rbp-50h] BYREF
  __m128 v59; // [rsp+C0h] [rbp-40h]
  __int128 v60; // [rsp+D0h] [rbp-30h] BYREF
  __int128 v61; // [rsp+E0h] [rbp-20h] BYREF
  __int128 v62; // [rsp+F0h] [rbp-10h] BYREF
  __m256i v63; // [rsp+100h] [rbp+0h] BYREF
  char v64; // [rsp+120h] [rbp+20h] BYREF
  char v65; // [rsp+121h] [rbp+21h]
  char v66; // [rsp+122h] [rbp+22h]
  char v67; // [rsp+123h] [rbp+23h]
  char v68; // [rsp+124h] [rbp+24h]
  char v69; // [rsp+125h] [rbp+25h]
  char v70; // [rsp+126h] [rbp+26h]
  char v71; // [rsp+127h] [rbp+27h]
  char v72; // [rsp+128h] [rbp+28h]
  char v73; // [rsp+129h] [rbp+29h]
  unsigned __int8 v74; // [rsp+12Ah] [rbp+2Ah]
  char v75; // [rsp+12Bh] [rbp+2Bh]
  char v76; // [rsp+12Ch] [rbp+2Ch]
  char v77; // [rsp+12Dh] [rbp+2Dh]
  char v78; // [rsp+12Eh] [rbp+2Eh]
  char v79; // [rsp+12Fh] [rbp+2Fh]
  __int64 v80; // [rsp+130h] [rbp+30h] BYREF
  __m128i v81; // [rsp+138h] [rbp+38h] BYREF

  CurrentProcessId = PsGetCurrentProcessId();
  if ( a2 < 0x60 || a3 < 0x60 )
    return 3221225507i64;
  v9 = *(_QWORD *)(a1 + 24);
  if ( *(_DWORD *)v9 != 1146443314 || *(_DWORD *)(v9 + 4) >= 5u || (unsigned int)(*(_DWORD *)(v9 + 8) - 8) > 8 )
    return 3221225506i64;
  KeAcquireSpinLockRaiseToDpc(&SpinLock);
  v10 = sub_140001470((__int64)CurrentProcessId, *(_QWORD *)(v9 + 16));
  if ( !v10 )
  {
    KeReleaseSpinLock(&SpinLock, v11);
    return 3221225506i64;
  }
  v60 = *(_OWORD *)v10;
  v61 = *((_OWORD *)v10 + 1);
  v62 = *((_OWORD *)v10 + 2);
  v63 = *(__m256i *)(v10 + 48);
  KeReleaseSpinLock(&SpinLock, v11);
  if ( !v63.m256i_i8[28] )
  {
    v13 = *(unsigned int *)(v9 + 4);
    if ( (_DWORD)v13 == v63.m256i_i32[6] )
    {
      sub_1400023A0(v13, v56);
      v14 = *(_BYTE *)(v9 + 4);
      v45 = *(unsigned int *)(v9 + 8);
      v44 = (char *)(v9 + 40);
      v46 = v56;
      v15 = 16i64;
      v47 = 16i64;
      v48 = (__int64 *)"stage-commit";
      v49 = 12i64;
      sub_140002C90((unsigned __int8)(v14 + 80), &v44, 3i64, &v81);
      v16 = *(_BYTE *)(v9 + 4);
      v80 = v61;
      v43[0] = v16;
      v44 = v43;
      v47 = *(unsigned int *)(v9 + 8);
      v48 = &v63.m256i_i64[1];
      v50 = (__m128i *)&v80;
      v52 = v56;
      v45 = 1i64;
      v46 = (char *)(v9 + 40);
      v49 = 16i64;
      v51 = 8i64;
      v53 = 16i64;
      v54 = v9 + 24;
      v55 = 16i64;
      sub_140002C90((unsigned __int8)(v16 + 48), &v44, 6i64, &v64);
      v17 = _mm_xor_ps((__m128)_mm_loadu_si128(&v81), v59);
      v18 = _mm_or_ps(v17, (__m128)_mm_srli_si128((__m128i)v17, 8));
      v19 = _mm_or_ps(v18, (__m128)_mm_srli_si128((__m128i)v18, 4));
      v20 = _mm_or_ps(v19, (__m128)_mm_srli_si128((__m128i)v19, 2));
      if ( !(unsigned __int8)_mm_cvtsi128_si32((__m128i)_mm_or_ps(v20, (__m128)_mm_srli_si128((__m128i)v20, 1))) )
      {
        v21 = v74;
        if ( !((unsigned __int8)(*(_BYTE *)(v9 + 56) ^ v64) | (unsigned __int8)(*(_BYTE *)(v9 + 67) ^ v75 | *(_BYTE *)(v9 + 68) ^ v76 | *(_BYTE *)(v9 + 69) ^ v77 | *(_BYTE *)(v9 + 70) ^ v78 | *(_BYTE *)(v9 + 71) ^ v79 | *(_BYTE *)(v9 + 57) ^ v65 | *(_BYTE *)(v9 + 58) ^ v66 | *(_BYTE *)(v9 + 59) ^ v67 | *(_BYTE *)(v9 + 60) ^ v68 | *(_BYTE *)(v9 + 61) ^ v69 | *(_BYTE *)(v9 + 62) ^ v70 | *(_BYTE *)(v9 + 63) ^ v71 | *(_BYTE *)(v9 + 64) ^ v72 | *(_BYTE *)(v9 + 65) ^ v73 | *(_BYTE *)(v9 + 66) ^ v74)) )
        {
          v22 = *(_DWORD *)(v9 + 4);
          v80 = v61;
          v45 = 16i64;
          v44 = (char *)&v61 + 8;
          LOBYTE(v21) = 97;
          v47 = 16i64;
          v46 = (char *)&v62 + 8;
          v48 = &v80;
          v49 = 8i64;
          sub_140002C90(v21, &v44, 3i64, &v81);
          v45 = 16i64;
          v44 = &v57;
          v46 = (char *)(v9 + 24);
          v48 = &v63.m256i_i64[1];
          v47 = 16i64;
          v50 = &v81;
          v49 = 16i64;
          v51 = 16i64;
          sub_140002C90((unsigned int)(v22 - 96), &v44, 4i64, &v64);
          v23 = 16i64;
          v24 = &v81;
          do
          {
            v24->m128i_i8[0] = 0;
            v24 = (__m128i *)((char *)v24 + 1);
            --v23;
          }
          while ( v23 );
          *(_BYTE *)(v9 + 72) = v58[0] ^ v64;
          *(_BYTE *)(v9 + 73) = v58[1] ^ v65;
          *(_BYTE *)(v9 + 74) = v58[2] ^ v66;
          *(_BYTE *)(v9 + 75) = v58[3] ^ v67;
          *(_BYTE *)(v9 + 76) = v58[4] ^ v68;
          *(_BYTE *)(v9 + 77) = v58[5] ^ v69;
          *(_BYTE *)(v9 + 78) = v58[6] ^ v70;
          *(_BYTE *)(v9 + 79) = v58[7] ^ v71;
          *(_BYTE *)(v9 + 80) = v58[8] ^ v72;
          *(_BYTE *)(v9 + 81) = v73 ^ v58[9];
          *(_BYTE *)(v9 + 82) = v74 ^ v58[10];
          *(_BYTE *)(v9 + 83) = v75 ^ v58[11];
          *(_BYTE *)(v9 + 84) = v76 ^ v58[12];
          *(_BYTE *)(v9 + 85) = v77 ^ v58[13];
          *(_BYTE *)(v9 + 86) = v78 ^ v58[14];
          *(_BYTE *)(v9 + 87) = v79 ^ v58[15];
          v25 = *(_BYTE *)(v9 + 4);
          v44 = &v63.m256i_i8[8];
          v46 = v43;
          v43[0] = v25;
          v50 = (__m128i *)v58;
          v45 = 16i64;
          v47 = 1i64;
          v48 = (__int64 *)(v9 + 56);
          v49 = 16i64;
          v51 = 16i64;
          sub_140002C90((unsigned __int8)(v25 + 112), &v44, 4i64, &v81);
          *(__m128i *)&v63.m256i_u64[1] = v81;
          KeAcquireSpinLockRaiseToDpc(&SpinLock);
          v26 = sub_140001470((__int64)CurrentProcessId, *(_QWORD *)(v9 + 16));
          v28 = v26;
          if ( v26 )
          {
            if ( !v26[76] )
            {
              v29 = *((_DWORD *)v26 + 18);
              if ( v29 == *(_DWORD *)(v9 + 4) )
              {
                v30 = *(_OWORD *)&v63.m256i_u64[1];
                v31 = v29 + 1;
                *((_DWORD *)v28 + 18) = v31;
                *(_OWORD *)(v28 + 56) = v30;
                *(_DWORD *)(v9 + 92) = v31;
                *(_DWORD *)(v9 + 88) = 1364541763;
                KeReleaseSpinLock(&SpinLock, v27);
LABEL_23:
                v34 = v56;
                v35 = 64i64;
                do
                {
                  *v34++ = 0;
                  --v35;
                }
                while ( v35 );
                v36 = 16i64;
                v37 = &v64;
                do
                {
                  *v37++ = 0;
                  --v36;
                }
                while ( v36 );
                v38 = 16i64;
                v39 = &v81;
                do
                {
                  v39->m128i_i8[0] = 0;
                  v39 = (__m128i *)((char *)v39 + 1);
                  --v38;
                }
                while ( v38 );
                v40 = &v64;
                do
                {
                  *v40++ = 0;
                  --v15;
                }
                while ( v15 );
                *a4 = 96i64;
                return 0i64;
              }
            }
          }
          KeReleaseSpinLock(&SpinLock, v27);
        }
      }
      KeAcquireSpinLockRaiseToDpc(&SpinLock);
      v32 = sub_140001470((__int64)CurrentProcessId, *(_QWORD *)(v9 + 16));
      if ( v32 )
        v32[76] = 1;
      KeReleaseSpinLock(&SpinLock, v33);
      sub_140001390((__int64)&v60, v9, v63.m256i_i32[6]);
      goto LABEL_23;
    }
  }
  KeAcquireSpinLockRaiseToDpc(&SpinLock);
  v41 = sub_140001470((__int64)CurrentProcessId, *(_QWORD *)(v9 + 16));
  if ( v41 )
    v41[76] = 1;
  KeReleaseSpinLock(&SpinLock, v42);
  sub_140001390((__int64)&v60, v9, v63.m256i_i32[6]);
  result = 0i64;
  *a4 = 96i64;
  return result;
}


// --- Function: sub_140001FB0 ---
__int64 __fastcall sub_140001FB0(void *a1, __int64 *a2)
{
  NTSTATUS v2; // ebx
  _UNICODE_STRING *PoolWithTag; // rax
  _UNICODE_STRING *v5; // rdi
  NTSTATUS v6; // ebx
  SIZE_T v7; // r14
  unsigned int *v8; // rax
  unsigned int *v9; // rdi
  unsigned int v10; // er12
  __int64 v11; // rcx
  char *v12; // rsi
  unsigned __int16 v13; // bx
  char *v14; // r13
  __int64 v15; // r15
  __int64 v16; // r8
  __int64 v17; // rdx
  __int64 v18; // rcx
  unsigned __int8 *v19; // rdx
  __int64 v20; // rax
  ULONG ProcessInformationLength; // [rsp+60h] [rbp-A0h] BYREF
  void *ProcessHandle; // [rsp+68h] [rbp-98h] BYREF
  void *FileHandle; // [rsp+70h] [rbp-90h] BYREF
  union _LARGE_INTEGER ByteOffset; // [rsp+78h] [rbp-88h] BYREF
  __int64 *v25; // [rsp+80h] [rbp-80h]
  struct _CLIENT_ID ClientId; // [rsp+88h] [rbp-78h] BYREF
  struct _IO_STATUS_BLOCK IoStatusBlock; // [rsp+98h] [rbp-68h] BYREF
  struct _OBJECT_ATTRIBUTES ObjectAttributes; // [rsp+A8h] [rbp-58h] BYREF
  struct _OBJECT_ATTRIBUTES v29; // [rsp+D8h] [rbp-28h] BYREF
  char FileInformation[8]; // [rsp+108h] [rbp+8h] BYREF
  SIZE_T NumberOfBytes; // [rsp+110h] [rbp+10h]

  v25 = a2;
  *a2 = 0i64;
  ClientId.UniqueProcess = a1;
  FileHandle = 0i64;
  ProcessHandle = 0i64;
  ProcessInformationLength = 0;
  ClientId.UniqueThread = 0i64;
  ObjectAttributes.Length = 48;
  memset(&ObjectAttributes.RootDirectory, 0, 20);
  *(_OWORD *)&ObjectAttributes.SecurityDescriptor = 0i64;
  v2 = ZwOpenProcess(&ProcessHandle, 0x1000u, &ObjectAttributes, &ClientId);
  if ( v2 < 0 )
    return (unsigned int)v2;
  ZwQueryInformationProcess(ProcessHandle, ProcessImageFileName, 0i64, 0, &ProcessInformationLength);
  if ( !ProcessInformationLength )
  {
    ZwClose(ProcessHandle);
    return 3221226021i64;
  }
  PoolWithTag = (_UNICODE_STRING *)ExAllocatePoolWithTag(PagedPool, ProcessInformationLength, 0x326B6344u);
  v5 = PoolWithTag;
  if ( !PoolWithTag )
  {
    ZwClose(ProcessHandle);
    return 3221225626i64;
  }
  v2 = ZwQueryInformationProcess(
         ProcessHandle,
         ProcessImageFileName,
         PoolWithTag,
         ProcessInformationLength,
         &ProcessInformationLength);
  ZwClose(ProcessHandle);
  if ( v2 < 0 )
  {
    ExFreePoolWithTag(v5, 0x326B6344u);
    return (unsigned int)v2;
  }
  v29.Length = 48;
  v29.RootDirectory = 0i64;
  v29.Attributes = 576;
  v29.ObjectName = v5;
  *(_OWORD *)&v29.SecurityDescriptor = 0i64;
  v2 = ZwCreateFile(&FileHandle, 0x80100000, &v29, &IoStatusBlock, 0i64, 0x80u, 1u, 1u, 0x60u, 0i64, 0);
  ExFreePoolWithTag(v5, 0x326B6344u);
  if ( v2 < 0 )
    return (unsigned int)v2;
  v6 = ZwQueryInformationFile(FileHandle, &IoStatusBlock, FileInformation, 0x18u, FileStandardInformation);
  if ( v6 < 0 || (v7 = NumberOfBytes, (__int64)NumberOfBytes > 0x4000000) )
  {
    ZwClose(FileHandle);
    if ( v6 >= 0 )
      return (unsigned int)-1073739516;
    return (unsigned int)v6;
  }
  v8 = (unsigned int *)ExAllocatePoolWithTag(PagedPool, NumberOfBytes, 0x326B6344u);
  v9 = v8;
  if ( !v8 )
  {
    ZwClose(FileHandle);
    return 3221225626i64;
  }
  ByteOffset.QuadPart = 0i64;
  v6 = ZwReadFile(FileHandle, 0i64, 0i64, 0i64, &IoStatusBlock, v8, v7, &ByteOffset, 0i64);
  ZwClose(FileHandle);
  if ( v6 < 0 )
  {
    ExFreePoolWithTag(v9, 0x326B6344u);
    return (unsigned int)v6;
  }
  v10 = -1073741701;
  if ( v7 >= 0x40 && *(_WORD *)v9 == 23117 )
  {
    v11 = v9[15];
    if ( v11 + 264 <= v7 )
    {
      v12 = (char *)v9 + v11;
      if ( *(unsigned int *)((char *)v9 + v11) == 17744 )
      {
        v13 = 0;
        v14 = &v12[*((unsigned __int16 *)v12 + 10)];
        if ( *((_WORD *)v12 + 3) )
        {
          while ( 1 )
          {
            v15 = 40i64 * v13;
            if ( RtlCompareMemory(&v14[v15 + 24], ".text", 5ui64) == 5 )
              break;
            if ( ++v13 >= *((_WORD *)v12 + 3) )
              goto LABEL_29;
          }
          v16 = *(unsigned int *)&v14[v15 + 40];
          v17 = *(unsigned int *)&v14[v15 + 44];
          if ( v17 + v16 <= v7 )
          {
            v18 = 0xCBF29CE484222325ui64;
            if ( *(_DWORD *)&v14[v15 + 40] )
            {
              v19 = (unsigned __int8 *)v9 + v17;
              do
              {
                v20 = *v19++;
                v18 = 0x100000001B3i64 * (v20 ^ v18);
                --v16;
              }
              while ( v16 );
            }
            v10 = 0;
            *v25 = v18;
          }
        }
      }
    }
  }
LABEL_29:
  ExFreePoolWithTag(v9, 0x326B6344u);
  return v10;
}


// --- Function: sub_1400023A0 ---
__int128 *__fastcall sub_1400023A0(int a1, _OWORD *a2)
{
  char *v2; // rax
  signed __int64 v3; // rbx
  char *v4; // rdi
  int v5; // edx
  _BYTE *v6; // r10
  __int64 v7; // rsi
  int v8; // er8
  char v9; // r9
  int v10; // ecx
  int v11; // ecx
  int v12; // ecx
  int v13; // ecx
  int v14; // ecx
  int v15; // ecx
  int v16; // ecx
  int v17; // ecx
  int v18; // ecx
  int v19; // ecx
  int v20; // edx
  int v21; // ecx
  int v22; // edx
  int v23; // ecx
  int v24; // edx
  int v25; // edx
  __int128 *result; // rax
  __int64 v27; // rcx
  __int128 v28; // xmm1
  __int128 v29; // xmm0
  __int128 v30; // xmm1
  __int128 v32[5]; // [rsp+50h] [rbp-88h] BYREF

  if ( a1 )
  {
    switch ( a1 )
    {
      case 1:
        v2 = (char *)&unk_140004290;
        break;
      case 2:
        v2 = (char *)&unk_1400042E0;
        break;
      case 3:
        v2 = (char *)&unk_140004330;
        break;
      default:
        v2 = (char *)&unk_140004380;
        break;
    }
  }
  else
  {
    v2 = (char *)&unk_140004240;
  }
  v3 = (char *)v32 - v2;
  v4 = (char *)((char *)v32 + 1 - v2);
  v5 = dword_140004220[a1];
  v6 = v2 + 2;
  v7 = -2i64 - (_QWORD)v2;
  do
  {
    v8 = (_DWORD)v6 + v7;
    v9 = 37 * ((_BYTE)v6 + v7);
    v10 = (_DWORD)v6 + v7 + 1664525 * v5 + 1013904223;
    v6[v3 - 2] = (v9 + 93) ^ *(v6 - 2) ^ BYTE2(v10);
    v11 = (_DWORD)v6 + v7 + 1664525 * v10 + 1013904224;
    v6[(_QWORD)v4 - 2] = (v9 - 126) ^ *(v6 - 1) ^ BYTE2(v11);
    v12 = (_DWORD)v6 + v7 + 1664525 * v11 + 1013904225;
    v6[v3] = *v6 ^ (v9 - 89) ^ BYTE2(v12);
    v13 = (_DWORD)v6 + v7 + 1664525 * v12 + 1013904226;
    v4[(_QWORD)v6] = (v9 - 52) ^ v6[1] ^ BYTE2(v13);
    v14 = (_DWORD)v6 + v7 + 1664525 * v13 + 1013904227;
    v6[(char *)v32 + 2 - v2] = (v9 - 15) ^ v6[2] ^ BYTE2(v14);
    v15 = (_DWORD)v6 + v7 + 1664525 * v14 + 1013904228;
    v6[(char *)v32 + 3 - v2] = (v9 + 22) ^ v6[3] ^ BYTE2(v15);
    v16 = (_DWORD)v6 + v7 + 1664525 * v15 + 1013904229;
    v6[(char *)v32 + 4 - v2] = (v9 + 59) ^ v6[4] ^ BYTE2(v16);
    v17 = (_DWORD)v6 + v7 + 1664525 * v16 + 1013904230;
    v6[(char *)v32 + 5 - v2] = (v9 + 96) ^ v6[5] ^ BYTE2(v17);
    v6[(char *)v32 + 6 - v2] = (v9 - 123) ^ v6[6] ^ ((unsigned int)((_DWORD)v6 + v7 + 1664525 * v17 + 1013904231) >> 16);
    v18 = (_DWORD)v6 + v7 + 1664525 * ((_DWORD)v6 + v7 + 1664525 * v17 + 1013904231) + 1013904232;
    v6[(char *)v32 + 7 - v2] = (v9 - 86) ^ v6[7] ^ BYTE2(v18);
    v19 = (_DWORD)v6 + v7 + 1664525 * v18 + 1013904233;
    v20 = (_DWORD)v6 + v7 + 1664525 * v19 + 1013904234;
    v6[(char *)v32 + 8 - v2] = (v9 - 49) ^ v6[8] ^ BYTE2(v19);
    v6[(char *)v32 + 9 - v2] = (v9 - 12) ^ v6[9] ^ BYTE2(v20);
    v21 = (_DWORD)v6 + v7 + 1664525 * v20 + 1013904235;
    v22 = (_DWORD)v6 + v7 + 1664525 * v21 + 1013904236;
    v6[(char *)v32 + 10 - v2] = (v9 + 25) ^ v6[10] ^ BYTE2(v21);
    v6[(char *)v32 + 11 - v2] = (v9 + 62) ^ v6[11] ^ BYTE2(v22);
    v23 = (_DWORD)v6 + v7 + 1664525 * v22 + 1013904237;
    v24 = (_DWORD)v6 + v7 + 1664525 * v23 + 1013904238;
    v6[(char *)v32 + 12 - v2] = (v9 + 99) ^ v6[12] ^ BYTE2(v23);
    v6[(char *)v32 + 13 - v2] = (v9 - 120) ^ v6[13] ^ BYTE2(v24);
    v25 = (_DWORD)v6 + v7 + 1664525 * v24 + 1013904239;
    v6[(char *)v32 + 14 - v2] = (v9 - 83) ^ v6[14] ^ BYTE2(v25);
    v6 += 18;
    v5 = v8 + 1664525 * v25 + 1013904240;
    v6[(char *)v32 + 15 - v2 - 18] = (v9 - 46) ^ *(v6 - 3) ^ BYTE2(v5);
  }
  while ( (unsigned __int64)&v6[v7] < 0x48 );
  result = v32;
  v27 = 72i64;
  v28 = v32[1];
  *a2 = v32[0];
  v29 = v32[2];
  a2[1] = v28;
  v30 = v32[3];
  a2[2] = v29;
  a2[3] = v30;
  do
  {
    *(_BYTE *)result = 0;
    result = (__int128 *)((char *)result + 1);
    --v27;
  }
  while ( v27 );
  return result;
}


// --- Function: sub_140002810 ---
__m128i *__fastcall sub_140002810(__int64 a1, __int64 a2, __int64 a3)
{
  __int64 v4; // rcx
  __m128 v5; // xmm1
  __m128 v6; // xmm1
  __m128 v7; // xmm1
  __m128 v8; // xmm1
  __m128i si128; // xmm2
  __int64 v10; // rbx
  __m128i *result; // rax
  __m128i *v12; // [rsp+20h] [rbp-60h] BYREF
  __int64 v13; // [rsp+28h] [rbp-58h]
  __int64 *v14; // [rsp+30h] [rbp-50h]
  __int64 v15; // [rsp+38h] [rbp-48h]
  __int64 *v16; // [rsp+40h] [rbp-40h]
  __int64 v17; // [rsp+48h] [rbp-38h]
  __m128i v18; // [rsp+50h] [rbp-30h] BYREF
  __int64 v19; // [rsp+60h] [rbp-20h] BYREF
  __int64 v20; // [rsp+68h] [rbp-18h] BYREF

  v19 = a2;
  v12 = (__m128i *)&unk_1400043E8;
  v20 = a1;
  v14 = (__int64 *)"table-check";
  v13 = 32i64;
  v15 = 11i64;
  LOBYTE(a1) = -89;
  sub_140002C90(a1, &v12, 2i64, &v18);
  v5 = _mm_xor_ps((__m128)_mm_loadu_si128(&v18), (__m128)_mm_loadu_si128((const __m128i *)&xmmword_140004408));
  v6 = _mm_or_ps(v5, (__m128)_mm_srli_si128((__m128i)v5, 8));
  v7 = _mm_or_ps(v6, (__m128)_mm_srli_si128((__m128i)v6, 4));
  v8 = _mm_or_ps(v7, (__m128)_mm_srli_si128((__m128i)v7, 2));
  if ( (unsigned __int8)_mm_cvtsi128_si32((__m128i)_mm_or_ps(v8, (__m128)_mm_srli_si128((__m128i)v8, 1))) )
  {
    si128 = _mm_load_si128((const __m128i *)&xmmword_140004550);
    v18.m128i_i64[0] = __PAIR64__(
                         _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                      (__m128)_mm_sub_epi8(_mm_cvtsi32_si128(0x7060504u), si128),
                                                      (__m128)_mm_cvtsi32_si128(v18.m128i_u32[1]))),
                         _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                      (__m128)_mm_sub_epi8(_mm_cvtsi32_si128(0x3020100u), si128),
                                                      (__m128)_mm_cvtsi32_si128(v18.m128i_u32[0]))));
    v18.m128i_i64[1] = __PAIR64__(
                         _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                      (__m128)_mm_sub_epi8(_mm_cvtsi32_si128(0xF0E0D0Cu), si128),
                                                      (__m128)_mm_cvtsi32_si128(v18.m128i_u32[3]))),
                         _mm_cvtsi128_si32((__m128i)_mm_xor_ps(
                                                      (__m128)_mm_sub_epi8(_mm_cvtsi32_si128(0xB0A0908u), si128),
                                                      (__m128)_mm_cvtsi32_si128(v18.m128i_u32[2]))));
  }
  v15 = 8i64;
  v12 = &v18;
  v17 = 8i64;
  v14 = &v19;
  v10 = 16i64;
  v13 = 16i64;
  v16 = &v20;
  LOBYTE(v4) = 37;
  sub_140002C90(v4, &v12, 3i64, a3);
  result = &v18;
  do
  {
    result->m128i_i8[0] = 0;
    result = (__m128i *)((char *)result + 1);
    --v10;
  }
  while ( v10 );
  return result;
}


// --- Function: sub_1400029B0 ---
__int64 __fastcall sub_1400029B0(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  __int64 v4; // r10
  _DWORD *v7; // rcx
  int v8; // eax
  __int64 v9; // r9
  _DWORD *v10; // rcx
  int v11; // eax
  __int64 v12; // r9
  _DWORD *v13; // rcx
  int v14; // eax
  __int64 v15; // r8
  _DWORD *v16; // rcx
  __int64 result; // rax
  unsigned __int64 i; // rdi
  int v19; // er9
  __int64 v20; // r8
  _DWORD *v21; // rcx

  v4 = *(_DWORD *)(a1 + 16) & 3;
  *(_DWORD *)(a1 + 4 * v4) ^= (unsigned __int8)a3 << (8 * (*(_BYTE *)(a1 + 16) & 3));
  v7 = (_DWORD *)(a1 + 4i64 * (((_BYTE)v4 + 1) & 3));
  *v7 += *(_DWORD *)(a1 + 16) + (unsigned __int8)a3 + *(unsigned __int8 *)(a1 + 20);
  v8 = *(_DWORD *)(a1 + 16) + 1;
  *(_DWORD *)(a1 + 16) = v8;
  if ( (v8 & 3) == 0 )
    sub_140002BA0(a1, v8 + (unsigned int)*(unsigned __int8 *)(a1 + 20));
  v9 = *(_DWORD *)(a1 + 16) & 3;
  *(_DWORD *)(a1 + 4 * v9) ^= BYTE1(a3) << (8 * (*(_BYTE *)(a1 + 16) & 3));
  v10 = (_DWORD *)(a1 + 4i64 * (((_BYTE)v9 + 1) & 3));
  *v10 += *(_DWORD *)(a1 + 16) + BYTE1(a3) + *(unsigned __int8 *)(a1 + 20);
  v11 = *(_DWORD *)(a1 + 16) + 1;
  *(_DWORD *)(a1 + 16) = v11;
  if ( (v11 & 3) == 0 )
    sub_140002BA0(a1, v11 + (unsigned int)*(unsigned __int8 *)(a1 + 20));
  v12 = *(_DWORD *)(a1 + 16) & 3;
  *(_DWORD *)(a1 + 4 * v12) ^= BYTE2(a3) << (8 * (*(_BYTE *)(a1 + 16) & 3));
  v13 = (_DWORD *)(a1 + 4i64 * (((_BYTE)v12 + 1) & 3));
  *v13 += *(_DWORD *)(a1 + 16) + BYTE2(a3) + *(unsigned __int8 *)(a1 + 20);
  v14 = *(_DWORD *)(a1 + 16) + 1;
  *(_DWORD *)(a1 + 16) = v14;
  if ( (v14 & 3) == 0 )
    sub_140002BA0(a1, v14 + (unsigned int)*(unsigned __int8 *)(a1 + 20));
  v15 = *(_DWORD *)(a1 + 16) & 3;
  *(_DWORD *)(a1 + 4 * v15) ^= BYTE3(a3) << (8 * (*(_BYTE *)(a1 + 16) & 3));
  v16 = (_DWORD *)(a1 + 4i64 * (((_BYTE)v15 + 1) & 3));
  *v16 += *(_DWORD *)(a1 + 16) + BYTE3(a3) + *(unsigned __int8 *)(a1 + 20);
  result = (unsigned int)(*(_DWORD *)(a1 + 16) + 1);
  *(_DWORD *)(a1 + 16) = result;
  if ( (result & 3) == 0 )
    result = sub_140002BA0(a1, (unsigned int)result + *(unsigned __int8 *)(a1 + 20));
  for ( i = 0i64; i < a3; ++i )
  {
    v19 = *(unsigned __int8 *)(i + a2);
    v20 = *(_DWORD *)(a1 + 16) & 3;
    *(_DWORD *)(a1 + 4 * v20) ^= v19 << (8 * (*(_BYTE *)(a1 + 16) & 3));
    v21 = (_DWORD *)(a1 + 4i64 * (((_BYTE)v20 + 1) & 3));
    *v21 += *(_DWORD *)(a1 + 16) + v19 + *(unsigned __int8 *)(a1 + 20);
    result = (unsigned int)(*(_DWORD *)(a1 + 16) + 1);
    *(_DWORD *)(a1 + 16) = result;
    if ( (result & 3) == 0 )
      result = sub_140002BA0(a1, (unsigned int)result + *(unsigned __int8 *)(a1 + 20));
  }
  return result;
}


// --- Function: sub_140002BA0 ---
__int64 __fastcall sub_140002BA0(_DWORD *a1, unsigned int a2)
{
  int v2; // ebx
  unsigned int v3; // er10
  int v4; // er9
  int v5; // er8
  int v6; // ebx
  int v7; // er9
  __int64 result; // rax

  v2 = a1[1];
  v3 = a1[3];
  v4 = a1[2];
  v5 = *a1 + __ROL4__(v2 ^ (a2 - 1640531527), (a2 + 15 * (a2 / 0x11) + 3) & 0x1F);
  a1[1] = v5;
  v6 = __ROL4__(v5 + v4 + 2135587861, (a2 % 0xD + 5) & 0x1F) ^ v2;
  a1[3] = v6;
  v7 = v3 + __ROL4__(v5 ^ 0xA5A5A5A5, (a2 % 0xB + 7) & 0x1F) + v4;
  *a1 = v7;
  result = v3 ^ __ROR4__(v7 + v6 - 2048144789, (a2 % 7 + 11) & 0x1F);
  a1[2] = result;
  return result;
}


// --- Function: sub_140002C90 ---
__int64 __fastcall sub_140002C90(unsigned __int8 a1, __int64 a2, unsigned int a3, __int64 a4)
{
  int v5; // edx
  int v6; // esi
  int v7; // er9
  unsigned int v8; // er12
  unsigned int v9; // er15
  __int64 v10; // rdi
  unsigned int v11; // er13
  __int64 v12; // r14
  int v13; // er11
  int v14; // edi
  unsigned int v15; // er8
  int v16; // er9
  unsigned int v17; // ebx
  int v18; // esi
  int v19; // er8
  int v20; // er9
  int v21; // er11
  int v22; // edi
  int v23; // er8
  char v24; // cl
  unsigned int v25; // er10
  unsigned int v26; // er15
  int v27; // er9
  __int64 result; // rax
  int v30; // [rsp+28h] [rbp-60h] BYREF
  unsigned int v31; // [rsp+2Ch] [rbp-5Ch]
  int v32; // [rsp+30h] [rbp-58h]
  unsigned int v33; // [rsp+34h] [rbp-54h]
  int v34; // [rsp+38h] [rbp-50h]
  unsigned __int8 v35; // [rsp+3Ch] [rbp-4Ch]

  v5 = 0;
  v6 = a1 ^ 0x243F6A88;
  v7 = (a1 << 24) ^ 0x13198A2E;
  v30 = v6;
  v32 = v7;
  v8 = (73244475 * a1) ^ 0x3707344;
  v34 = 0;
  v9 = (-1640531527 * a3) ^ 0x85A308D3;
  v33 = v8;
  v31 = v9;
  v35 = a1;
  if ( a3 )
  {
    v10 = a3;
    do
    {
      sub_1400029B0((__int64)&v30, *(_QWORD *)a2, *(_QWORD *)(a2 + 8));
      a2 += 16i64;
      --v10;
    }
    while ( v10 );
    a1 = v35;
    v5 = v34;
    v8 = v33;
    v7 = v32;
    v9 = v31;
    v6 = v30;
  }
  v11 = a1 + v5 + 1;
  v12 = 3i64;
  do
  {
    v13 = v6 + __ROL4__(v9 ^ (v11 - 1640531527), (v11 + 15 * (v11 / 0x11) + 3) & 0x1F);
    v14 = v9 ^ __ROL4__(v7 + v13 + 2135587861, (v11 % 0xD + 5) & 0x1F);
    v15 = v7 + v8 + __ROL4__(v13 ^ 0xA5A5A5A5, (v11 % 0xB + 7) & 0x1F);
    v16 = v8 ^ __ROR4__(v14 + v15 - 2048144789, (v11 % 7 + 11) & 0x1F);
    v17 = v15 + __ROL4__(v13 ^ (v11 - 1640531526), (v11 + 1 + 15 * ((v11 + 1) / 0x11) + 3) & 0x1F);
    v18 = v13 ^ __ROL4__(v17 + v16 + 2135587861, ((v11 + 1) % 0xD + 5) & 0x1F);
    v19 = v14 + v16 + __ROL4__(v17 ^ 0xA5A5A5A5, ((v11 + 1) % 0xB + 7) & 0x1F);
    v20 = v14 ^ __ROR4__(v19 + v18 - 2048144789, ((v11 + 1) % 7 + 11) & 0x1F);
    v21 = v19 + __ROL4__(v17 ^ (v11 - 1640531525), (v11 + 2 + 15 * ((v11 + 2) / 0x11) + 3) & 0x1F);
    v22 = v17 ^ __ROL4__(v21 + v20 + 2135587861, ((v11 + 2) % 0xD + 5) & 0x1F);
    v23 = v20 + v18 + __ROL4__(v21 ^ 0xA5A5A5A5, ((v11 + 2) % 0xB + 7) & 0x1F);
    v24 = ((v11 + 2) % 7 + 11) & 0x1F;
    v25 = v11 + 3;
    v26 = v11 - 1640531524;
    v11 += 4;
    v27 = v18 ^ __ROR4__(v23 + v22 - 2048144789, v24);
    v9 = v23 + __ROL4__(v21 ^ v26, (v25 + 15 * (v25 / 0x11) + 3) & 0x1F);
    v8 = v21 ^ __ROL4__(v9 + v27 + 2135587861, (v25 % 0xD + 5) & 0x1F);
    v6 = v27 + v22 + __ROL4__(v9 ^ 0xA5A5A5A5, (v25 % 0xB + 7) & 0x1F);
    v7 = v22 ^ __ROR4__(v6 + v8 - 2048144789, (v25 % 7 + 11) & 0x1F);
    --v12;
  }
  while ( v12 );
  *(_BYTE *)(a4 + 1) = BYTE1(v6);
  *(_BYTE *)(a4 + 2) = BYTE2(v6);
  *(_BYTE *)(a4 + 5) = BYTE1(v9);
  *(_BYTE *)(a4 + 6) = BYTE2(v9);
  *(_WORD *)(a4 + 8) = v7;
  *(_BYTE *)(a4 + 10) = BYTE2(v7);
  *(_BYTE *)(a4 + 13) = BYTE1(v8);
  result = HIWORD(v8);
  *(_BYTE *)a4 = v6;
  *(_BYTE *)(a4 + 4) = v9;
  *(_BYTE *)(a4 + 12) = v8;
  *(_BYTE *)(a4 + 15) = HIBYTE(v8);
  *(_BYTE *)(a4 + 3) = HIBYTE(v6);
  *(_BYTE *)(a4 + 7) = HIBYTE(v9);
  *(_BYTE *)(a4 + 11) = HIBYTE(v7);
  *(_BYTE *)(a4 + 14) = BYTE2(v8);
  return result;
}


// --- Function: sub_140003120 ---
_QWORD *__fastcall sub_140003120(__int64 a1)
{
  _QWORD *result; // rax
  int v3; // er9
  _OWORD *v4; // rcx
  _OWORD *v5; // rcx
  _OWORD *v6; // rdx
  _OWORD *v7; // rcx
  _OWORD *v8; // rcx
  _OWORD *v9; // rcx
  _OWORD *v10; // rcx
  _OWORD *v11; // rcx
  _OWORD *v12; // rcx
  _OWORD *v13; // rcx
  _OWORD *v14; // rcx
  _OWORD *v15; // rcx
  _OWORD *v16; // rcx
  _OWORD *v17; // rcx
  _OWORD *v18; // rcx
  _OWORD *v19; // rcx

  result = &unk_1400050A0;
  v3 = 2;
  do
  {
    if ( *((_BYTE *)result - 3) && *(result - 10) == a1 )
    {
      v4 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 - 160);
      *v4 = 0i64;
      v4[1] = 0i64;
      v4[2] = 0i64;
      v4[3] = 0i64;
      v4[4] = 0i64;
    }
    if ( *((_BYTE *)result + 77) && *result == a1 )
    {
      v5 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 - 80);
      *v5 = 0i64;
      v5[1] = 0i64;
      v5[2] = 0i64;
      v5[3] = 0i64;
      v5[4] = 0i64;
    }
    if ( *((_BYTE *)result + 157) && result[10] == a1 )
    {
      v6 = (_OWORD *)((char *)&unk_140005050 + 80 * v3);
      *v6 = 0i64;
      v6[1] = 0i64;
      v6[2] = 0i64;
      v6[3] = 0i64;
      v6[4] = 0i64;
    }
    if ( *((_BYTE *)result + 237) && result[20] == a1 )
    {
      v7 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 80);
      *v7 = 0i64;
      v7[1] = 0i64;
      v7[2] = 0i64;
      v7[3] = 0i64;
      v7[4] = 0i64;
    }
    if ( *((_BYTE *)result + 317) && result[30] == a1 )
    {
      v8 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 160);
      *v8 = 0i64;
      v8[1] = 0i64;
      v8[2] = 0i64;
      v8[3] = 0i64;
      v8[4] = 0i64;
    }
    if ( *((_BYTE *)result + 397) && result[40] == a1 )
    {
      v9 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 240);
      *v9 = 0i64;
      v9[1] = 0i64;
      v9[2] = 0i64;
      v9[3] = 0i64;
      v9[4] = 0i64;
    }
    if ( *((_BYTE *)result + 477) && result[50] == a1 )
    {
      v10 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 320);
      *v10 = 0i64;
      v10[1] = 0i64;
      v10[2] = 0i64;
      v10[3] = 0i64;
      v10[4] = 0i64;
    }
    if ( *((_BYTE *)result + 557) && result[60] == a1 )
    {
      v11 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 400);
      *v11 = 0i64;
      v11[1] = 0i64;
      v11[2] = 0i64;
      v11[3] = 0i64;
      v11[4] = 0i64;
    }
    if ( *((_BYTE *)result + 637) && result[70] == a1 )
    {
      v12 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 480);
      *v12 = 0i64;
      v12[1] = 0i64;
      v12[2] = 0i64;
      v12[3] = 0i64;
      v12[4] = 0i64;
    }
    if ( *((_BYTE *)result + 717) && result[80] == a1 )
    {
      v13 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 560);
      *v13 = 0i64;
      v13[1] = 0i64;
      v13[2] = 0i64;
      v13[3] = 0i64;
      v13[4] = 0i64;
    }
    if ( *((_BYTE *)result + 797) && result[90] == a1 )
    {
      v14 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 640);
      *v14 = 0i64;
      v14[1] = 0i64;
      v14[2] = 0i64;
      v14[3] = 0i64;
      v14[4] = 0i64;
    }
    if ( *((_BYTE *)result + 877) && result[100] == a1 )
    {
      v15 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 720);
      *v15 = 0i64;
      v15[1] = 0i64;
      v15[2] = 0i64;
      v15[3] = 0i64;
      v15[4] = 0i64;
    }
    if ( *((_BYTE *)result + 957) && result[110] == a1 )
    {
      v16 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 800);
      *v16 = 0i64;
      v16[1] = 0i64;
      v16[2] = 0i64;
      v16[3] = 0i64;
      v16[4] = 0i64;
    }
    if ( *((_BYTE *)result + 1037) && result[120] == a1 )
    {
      v17 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 880);
      *v17 = 0i64;
      v17[1] = 0i64;
      v17[2] = 0i64;
      v17[3] = 0i64;
      v17[4] = 0i64;
    }
    if ( *((_BYTE *)result + 1117) && result[130] == a1 )
    {
      v18 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 960);
      *v18 = 0i64;
      v18[1] = 0i64;
      v18[2] = 0i64;
      v18[3] = 0i64;
      v18[4] = 0i64;
    }
    if ( *((_BYTE *)result + 1197) )
    {
      if ( result[140] == a1 )
      {
        v19 = (_OWORD *)((char *)&unk_140005050 + 80 * v3 + 1040);
        *v19 = 0i64;
        v19[1] = 0i64;
        v19[2] = 0i64;
        v19[3] = 0i64;
        v19[4] = 0i64;
      }
    }
    v3 += 16;
    result += 160;
  }
  while ( v3 - 2 < 32 );
  return result;
}


// --- Function: ZwQueryInformationProcess ---
// attributes: thunk
NTSTATUS __stdcall ZwQueryInformationProcess(
        HANDLE ProcessHandle,
        PROCESSINFOCLASS ProcessInformationClass,
        PVOID ProcessInformation,
        ULONG ProcessInformationLength,
        PULONG ReturnLength)
{
  return __imp_ZwQueryInformationProcess(
           ProcessHandle,
           ProcessInformationClass,
           ProcessInformation,
           ProcessInformationLength,
           ReturnLength);
}


// --- Function: sub_140003504 ---
__int64 __fastcall sub_140003504(__int64 a1, __int64 a2)
{
  __int64 result; // rax
  int v3; // edx

  result = *(_QWORD *)(a2 + 8);
  v3 = *(unsigned __int8 *)(*(unsigned int *)(*(_QWORD *)(a2 + 16) + 8i64) + result + 3);
  if ( (v3 & 0xF) != 0 )
    return v3 & 0xFFFFFFF0;
  return result;
}


// --- Function: sub_140003570 ---
__int64 sub_140003570()
{
  int v5; // er9
  char v7; // r8
  char v17; // dl

  _RAX = 0i64;
  __asm { cpuid }
  v5 = _RAX;
  _RAX = 1i64;
  v7 = 0;
  __asm { cpuid }
  if ( (_RCX & 0x100000) != 0 )
  {
    v7 = 8;
    if ( (_RCX & 0x8000000) != 0 && (_RCX & 0x10000000) != 0 )
    {
      __asm { xgetbv }
      v7 = 8;
      if ( (_RAX & 6) == 6 )
        v7 = 12;
    }
  }
  _RAX = 7i64;
  if ( v5 >= 7 )
  {
    __asm { cpuid }
    v17 = v7 | 2;
    if ( (_RBX & 0x200) == 0 )
      v17 = v7;
    v7 = v17;
    if ( (_RBX & 0x20) != 0 && (v17 & 4) != 0 )
      v7 = v17 | 0x10;
  }
  byte_140005000 = v7 | 1;
  return 0i64;
}


// --- Function: sub_140003610 ---
void __fastcall __noreturn sub_140003610(ULONG_PTR BugCheckParameter1)
{
  KeBugCheckEx(0xF7u, BugCheckParameter1, _security_cookie, BugCheckParameter3, 0i64);
}


// --- Function: _guard_check_icall_nop ---
void guard_check_icall_nop()
{
  ;
}


// --- Function: _guard_dispatch_icall_nop ---
__int64 __fastcall guard_dispatch_icall_nop()
{
  __int64 (*v0)(void); // rax

  return v0();
}


// --- Function: j__guard_dispatch_icall_nop ---
// attributes: thunk
__int64 __fastcall j__guard_dispatch_icall_nop()
{
  __int64 (*v0)(void); // rax

  return v0();
}


// --- Function: sub_1400036C0 ---
__int64 __fastcall sub_1400036C0(char *a1, unsigned __int8 a2, unsigned __int64 a3)
{
  __int64 result; // rax
  __int64 v4; // rdx
  __m128 v5; // xmm0
  char *v6; // r8
  __m128 *v7; // rdx
  _OWORD *v8; // r9
  unsigned __int64 v9; // r8
  __m128 *v10; // r9
  unsigned __int64 v11; // r8
  char *v12; // r9
  unsigned __int64 v13; // r8

  result = (__int64)a1;
  v4 = 0x101010101010101i64 * a2;
  v5 = _mm_movelh_ps((__m128)(unsigned __int64)v4, (__m128)(unsigned __int64)v4);
  if ( a3 >= 0x40 )
  {
    if ( (byte_140005000 & 2) != 0 && a3 >= 0x320 )
      return sub_140003800();
    *(__m128 *)a1 = v5;
    v6 = &a1[a3];
    a1 = (char *)((unsigned __int64)(a1 + 16) & 0xFFFFFFFFFFFFFFF0ui64);
    a3 = v6 - a1;
    if ( a3 >= 0x40 )
    {
      v7 = (__m128 *)&a1[a3 - 16];
      v8 = (_OWORD *)((unsigned __int64)&a1[a3 - 48] & 0xFFFFFFFFFFFFFFF0ui64);
      v9 = a3 >> 6;
      do
      {
        *(__m128 *)a1 = v5;
        *((__m128 *)a1 + 1) = v5;
        a1 += 64;
        --v9;
        *((__m128 *)a1 - 2) = v5;
        *((__m128 *)a1 - 1) = v5;
      }
      while ( v9 );
      *v8 = v5;
      v8[1] = v5;
      v8[2] = v5;
      *v7 = v5;
      return result;
    }
LABEL_9:
    v10 = (__m128 *)&a1[a3 - 16];
    *(__m128 *)a1 = v5;
    v11 = (a3 & 0x20) >> 1;
    *v10 = v5;
    *(__m128 *)&a1[v11] = v5;
    *(__m128 *)((char *)v10 - v11) = v5;
    return result;
  }
  if ( a3 >= 0x10 )
    goto LABEL_9;
  if ( a3 < 4 )
  {
    if ( a3 )
    {
      *a1 = v4;
      if ( a3 != 1 )
        *(_WORD *)&a1[a3 - 2] = v4;
    }
  }
  else
  {
    v12 = &a1[a3 - 4];
    *(_DWORD *)a1 = v4;
    v13 = (a3 & 8) >> 1;
    *(_DWORD *)v12 = v4;
    *(_DWORD *)&a1[v13] = v4;
    *(_DWORD *)&v12[-v13] = v4;
  }
  return result;
}


// --- Function: sub_140003800 ---
__int64 __fastcall sub_140003800(_OWORD *a1, __int64 a2, __int64 a3)
{
  __int128 v3; // xmm0
  __int64 result; // rax

  if ( (byte_140005000 & 1) == 0 )
    result = sub_140003880();
  *a1 = v3;
  a1[1] = v3;
  a1[2] = v3;
  a1[3] = v3;
  memset(
    (void *)((unsigned __int64)(a1 + 4) & 0xFFFFFFFFFFFFFFC0ui64),
    v3,
    (unsigned __int64)a1 + a3 - ((unsigned __int64)(a1 + 4) & 0xFFFFFFFFFFFFFFC0ui64));
  return result;
}


// --- Function: sub_140003880 ---
void sub_140003880()
{
  sub_140003570();
}


