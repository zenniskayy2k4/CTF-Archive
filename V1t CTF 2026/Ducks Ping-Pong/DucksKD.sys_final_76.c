// --- Function: sub_140001000 ---
NTSTATUS __fastcall sub_140001000(PDRIVER_OBJECT DriverObject)
{
  NTSTATUS result; // eax
  NTSTATUS v3; // edi
  struct _UNICODE_STRING DeviceName; // [rsp+40h] [rbp-28h] BYREF
  struct _UNICODE_STRING SymbolicLinkName; // [rsp+50h] [rbp-18h] BYREF

  *(_DWORD *)&DeviceName.Length = 2097182;
  DeviceName.Buffer = L"\\Device\\DucksKD";
  *(_DWORD *)&SymbolicLinkName.Length = 2621478;
  SymbolicLinkName.Buffer = L"\\DosDevices\\DucksKD";
  sub_140002140(&unk_1400040F0, 0i64, 768i64);
  KeInitializeSpinLock(&SpinLock);
  result = IoCreateDevice(DriverObject, 0, &DeviceName, 0x22u, 0x100u, 0, &DeviceObject);
  if ( result >= 0 )
  {
    v3 = IoCreateSymbolicLink(&SymbolicLinkName, &DeviceName);
    if ( v3 >= 0 )
    {
      DriverObject->MajorFunction[0] = (PDRIVER_DISPATCH)&sub_1400011A0;
      DriverObject->MajorFunction[2] = (PDRIVER_DISPATCH)&sub_140001110;
      DriverObject->MajorFunction[14] = (PDRIVER_DISPATCH)&sub_1400011D0;
      DriverObject->DriverUnload = (PDRIVER_UNLOAD)sub_140001580;
      DeviceObject->Flags |= 4u;
      DeviceObject->Flags &= ~0x80u;
      return 0;
    }
    else
    {
      _mm_lfence();
      IoDeleteDevice(DeviceObject);
      return v3;
    }
  }
  else
  {
    _mm_lfence();
  }
  return result;
}


// --- Function: sub_140001110 ---
__int64 __fastcall sub_140001110(__int64 a1, IRP *a2)
{
  KIRQL v3; // di
  HANDLE CurrentProcessId; // rax
  _QWORD *v5; // r8
  __int64 v6; // rdx

  v3 = KeAcquireSpinLockRaiseToDpc(&SpinLock);
  CurrentProcessId = PsGetCurrentProcessId();
  v5 = &unk_1400040F0;
  v6 = 32i64;
  do
  {
    if ( *((_BYTE *)v5 + 20) && (HANDLE)*v5 == CurrentProcessId )
    {
      *(_OWORD *)v5 = 0i64;
      v5[2] = 0i64;
    }
    v5 += 3;
    --v6;
  }
  while ( v6 );
  KeReleaseSpinLock(&SpinLock, v3);
  a2->IoStatus.Status = 0;
  a2->IoStatus.Information = 0i64;
  IofCompleteRequest(a2, 0);
  return 0i64;
}


// --- Function: sub_1400011A0 ---
__int64 __fastcall sub_1400011A0(__int64 a1, IRP *a2)
{
  a2->IoStatus.Status = 0;
  a2->IoStatus.Information = 0i64;
  IofCompleteRequest(a2, 0);
  return 0i64;
}


// --- Function: sub_1400011D0 ---
__int64 __fastcall sub_1400011D0(__int64 a1, IRP *a2)
{
  struct _IO_STACK_LOCATION *CurrentStackLocation; // rax
  unsigned int v4; // ebx
  __int64 v5; // rdi
  DWORD LowPart; // er14
  unsigned int Options; // ebp
  unsigned int Length; // esi
  HANDLE CurrentProcessId; // rax
  HANDLE v10; // r12
  struct _IRP *MasterIrp; // rbx
  KIRQL v12; // al
  int v13; // ecx
  KIRQL v14; // r10
  HANDLE *v15; // rax
  int v16; // ecx
  _BYTE *v17; // rax
  char *v18; // r9
  struct _IRP *v19; // rbx
  PMDL MdlAddress; // r14
  int v21; // ebp
  KIRQL v22; // al
  int v23; // ecx
  KIRQL v24; // r9
  HANDLE *v25; // rax
  char *v26; // rax
  struct _IRP *v27; // rbx
  KIRQL v28; // al
  int v29; // ecx
  KIRQL v30; // r9
  HANDLE *v31; // rax
  char *v32; // rdx
  struct _MDL *v33; // rax
  int v34; // eax
  __int64 v35; // rcx
  unsigned __int64 v36; // rax
  unsigned __int64 v37; // r8
  __int64 v39; // [rsp+58h] [rbp+10h] BYREF

  CurrentStackLocation = a2->Tail.Overlay.CurrentStackLocation;
  v4 = -1073741808;
  v5 = 0i64;
  LowPart = CurrentStackLocation->Parameters.Read.ByteOffset.LowPart;
  Options = CurrentStackLocation->Parameters.Create.Options;
  Length = CurrentStackLocation->Parameters.Read.Length;
  CurrentProcessId = PsGetCurrentProcessId();
  v10 = CurrentProcessId;
  if ( LowPart == 2236420 )
  {
    if ( Options >= 0x10 && Length >= 0x10 )
    {
      MasterIrp = a2->AssociatedIrp.MasterIrp;
      v39 = 0i64;
      if ( *(_DWORD *)&MasterIrp->Type == -404880606
        && (int)sub_1400015BC(CurrentProcessId, &v39) >= 0
        && v39 == 0x6598AE16E4AF8E05i64 )
      {
        v12 = KeAcquireSpinLockRaiseToDpc(&SpinLock);
        v13 = 0;
        v14 = v12;
        v15 = (HANDLE *)&unk_1400040F0;
        do
        {
          if ( *((_BYTE *)v15 + 20) && *v15 == v10 )
          {
            v18 = (char *)&unk_1400040F0 + 24 * v13;
            goto LABEL_17;
          }
          ++v13;
          v15 += 3;
        }
        while ( (__int64)v15 < (__int64)&SpinLock );
        v16 = 0;
        v17 = &unk_140004104;
        while ( *v17 )
        {
          ++v16;
          v17 += 24;
          if ( (__int64)v17 >= (__int64)&unk_140004404 )
            goto LABEL_18;
        }
        v18 = (char *)&unk_1400040F0 + 24 * v16;
        *((_QWORD *)v18 + 1) = 0i64;
        *(_QWORD *)v18 = v10;
        *((_DWORD *)v18 + 4) = 0;
        v18[20] = 1;
LABEL_17:
        if ( v18 )
        {
          *((_QWORD *)v18 + 1) = MasterIrp->MdlAddress;
          KeReleaseSpinLock(&SpinLock, v14);
          v4 = 0;
          v5 = 16i64;
        }
        else
        {
LABEL_18:
          KeReleaseSpinLock(&SpinLock, v14);
          v4 = -1073741670;
        }
        goto LABEL_63;
      }
LABEL_24:
      v4 = -1073741790;
      goto LABEL_63;
    }
LABEL_62:
    v4 = -1073741789;
    goto LABEL_63;
  }
  if ( LowPart != 2236424 )
  {
    if ( LowPart != 2236416 )
      goto LABEL_63;
    if ( Options < 0x38 || Length < 0x38 )
      goto LABEL_62;
    v27 = a2->AssociatedIrp.MasterIrp;
    if ( *(_DWORD *)(&v27->Size + 1) != -404880606 || *(_DWORD *)&v27->Type >= 3u )
      goto LABEL_24;
    v28 = KeAcquireSpinLockRaiseToDpc(&SpinLock);
    v29 = 0;
    v30 = v28;
    v31 = (HANDLE *)&unk_1400040F0;
    while ( !*((_BYTE *)v31 + 20) || *v31 != v10 )
    {
      ++v29;
      v31 += 3;
      if ( (__int64)v31 >= (__int64)&SpinLock )
        goto LABEL_43;
    }
    v32 = (char *)&unk_1400040F0 + 24 * v29;
    if ( !v32 || (v33 = (struct _MDL *)*((_QWORD *)v32 + 1)) == 0i64 || v33 != v27->MdlAddress )
    {
LABEL_43:
      KeReleaseSpinLock(&SpinLock, v30);
      goto LABEL_24;
    }
    v34 = *((_DWORD *)v32 + 4);
    if ( *(_DWORD *)&v27->Type == v34 )
    {
      *((_DWORD *)v32 + 4) = v34 + 1;
      KeReleaseSpinLock(&SpinLock, v30);
      v35 = *(unsigned int *)&v27->Type;
      if ( (_DWORD)v35 )
      {
        if ( (_DWORD)v35 == 1 )
        {
          v36 = 0xF9AC95FED5FBF6A9ui64;
        }
        else
        {
          v36 = 0i64;
          if ( (_DWORD)v35 == 2 )
            v36 = 0xA4C25EE6CD04DC19ui64;
        }
      }
      else
      {
        v36 = 0x41F59F05E7B2AB5Di64;
      }
      if ( v27->AssociatedIrp.MasterIrp == (struct _IRP *)v36 )
        v37 = qword_1400032B0[v35];
      else
        v37 = 0xDEADBEEFDEADBEEFui64;
      v27->ThreadListEntry.Flink = (struct _LIST_ENTRY *)(v37 ^ *(_QWORD *)&v27->Flags);
      if ( (_DWORD)v35 == 1 )
      {
        *(_OWORD *)&v27->ThreadListEntry.Blink = xmmword_1400032A0;
        goto LABEL_50;
      }
    }
    else
    {
      KeReleaseSpinLock(&SpinLock, v30);
      v27->ThreadListEntry.Flink = (struct _LIST_ENTRY *)(*(_QWORD *)&v27->Flags ^ 0xCCi64);
    }
    *(_OWORD *)&v27->ThreadListEntry.Blink = 0i64;
LABEL_50:
    v4 = 0;
    v5 = 56i64;
    goto LABEL_63;
  }
  if ( Options < 0x10 || Length < 8 )
    goto LABEL_62;
  v19 = a2->AssociatedIrp.MasterIrp;
  if ( *(_DWORD *)&v19->Type != -404880606 )
    goto LABEL_24;
  MdlAddress = v19->MdlAddress;
  v21 = 0;
  v22 = KeAcquireSpinLockRaiseToDpc(&SpinLock);
  v23 = 0;
  v24 = v22;
  v25 = (HANDLE *)&unk_1400040F0;
  while ( !*((_BYTE *)v25 + 20) || *v25 != v10 )
  {
    ++v23;
    v25 += 3;
    if ( (__int64)v25 >= (__int64)&SpinLock )
      goto LABEL_33;
  }
  v26 = (char *)&unk_1400040F0 + 24 * v23;
  if ( v26 && *((PMDL *)v26 + 1) == MdlAddress )
    v21 = *((_DWORD *)v26 + 4);
LABEL_33:
  KeReleaseSpinLock(&SpinLock, v24);
  *(_DWORD *)&v19->Type = -404880606;
  *(_DWORD *)(&v19->Size + 1) = v21;
  v4 = 0;
  v5 = 8i64;
LABEL_63:
  a2->IoStatus.Status = v4;
  a2->IoStatus.Information = v5;
  IofCompleteRequest(a2, 0);
  return v4;
}


// --- Function: sub_140001580 ---
void sub_140001580()
{
  struct _UNICODE_STRING SymbolicLinkName; // [rsp+20h] [rbp-18h] BYREF

  *(_DWORD *)&SymbolicLinkName.Length = 2621478;
  SymbolicLinkName.Buffer = L"\\DosDevices\\DucksKD";
  IoDeleteSymbolicLink(&SymbolicLinkName);
  if ( DeviceObject )
    IoDeleteDevice(DeviceObject);
}


// --- Function: sub_1400015BC ---
__int64 __fastcall sub_1400015BC(void *a1, __int64 *a2)
{
  NTSTATUS v2; // ebx
  _UNICODE_STRING *PoolWithTag; // rax
  _UNICODE_STRING *v4; // rdi
  SIZE_T v5; // rdi
  unsigned int *v6; // rax
  unsigned int *v7; // rbx
  NTSTATUS v9; // esi
  unsigned int v10; // er15
  __int64 v11; // rcx
  char *v12; // rsi
  unsigned __int16 v13; // r14
  char *v14; // r12
  __int64 v15; // rdx
  __int64 v16; // r8
  __int64 v17; // rcx
  unsigned __int8 *v18; // r8
  __int64 v19; // rax
  ULONG ProcessInformationLength; // [rsp+60h] [rbp-A0h] BYREF
  void *ProcessHandle; // [rsp+68h] [rbp-98h] BYREF
  void *FileHandle; // [rsp+70h] [rbp-90h] BYREF
  union _LARGE_INTEGER ByteOffset; // [rsp+78h] [rbp-88h] BYREF
  __int64 *v24; // [rsp+80h] [rbp-80h]
  struct _CLIENT_ID ClientId; // [rsp+88h] [rbp-78h] BYREF
  struct _IO_STATUS_BLOCK IoStatusBlock; // [rsp+98h] [rbp-68h] BYREF
  struct _OBJECT_ATTRIBUTES ObjectAttributes; // [rsp+A8h] [rbp-58h] BYREF
  struct _OBJECT_ATTRIBUTES v28; // [rsp+D8h] [rbp-28h] BYREF
  char FileInformation[8]; // [rsp+108h] [rbp+8h] BYREF
  SIZE_T NumberOfBytes; // [rsp+110h] [rbp+10h]

  v24 = a2;
  *a2 = 0i64;
  ClientId.UniqueProcess = a1;
  FileHandle = 0i64;
  ProcessHandle = 0i64;
  ObjectAttributes.Length = 48;
  ProcessInformationLength = 0;
  ClientId.UniqueThread = 0i64;
  memset(&ObjectAttributes.RootDirectory, 0, 20);
  *(_OWORD *)&ObjectAttributes.SecurityDescriptor = 0i64;
  v2 = ZwOpenProcess(&ProcessHandle, 0x1000u, &ObjectAttributes, &ClientId);
  if ( v2 < 0 )
    goto LABEL_9;
  ZwQueryInformationProcess(ProcessHandle, ProcessImageFileName, 0i64, 0, &ProcessInformationLength);
  if ( !ProcessInformationLength )
  {
    ZwClose(ProcessHandle);
    v2 = -1073741275;
LABEL_9:
    _mm_lfence();
    return (unsigned int)v2;
  }
  PoolWithTag = (_UNICODE_STRING *)ExAllocatePoolWithTag(PagedPool, ProcessInformationLength, 0x4B637544u);
  v4 = PoolWithTag;
  if ( !PoolWithTag )
  {
    ZwClose(ProcessHandle);
    v2 = -1073741670;
    goto LABEL_9;
  }
  v2 = ZwQueryInformationProcess(
         ProcessHandle,
         ProcessImageFileName,
         PoolWithTag,
         ProcessInformationLength,
         &ProcessInformationLength);
  ZwClose(ProcessHandle);
  _mm_lfence();
  if ( v2 < 0 )
  {
    ExFreePoolWithTag(v4, 0x4B637544u);
    goto LABEL_9;
  }
  v28.Length = 48;
  v28.RootDirectory = 0i64;
  v28.Attributes = 576;
  v28.ObjectName = v4;
  *(_OWORD *)&v28.SecurityDescriptor = 0i64;
  v2 = ZwCreateFile(&FileHandle, 0x80100000, &v28, &IoStatusBlock, 0i64, 0x80u, 1u, 1u, 0x60u, 0i64, 0);
  ExFreePoolWithTag(v4, 0x4B637544u);
  if ( v2 < 0 )
    goto LABEL_9;
  v2 = ZwQueryInformationFile(FileHandle, &IoStatusBlock, FileInformation, 0x18u, FileStandardInformation);
  if ( v2 < 0 || (v5 = NumberOfBytes, (__int64)NumberOfBytes > 0x4000000) )
  {
    ZwClose(FileHandle);
    if ( v2 >= 0 )
      return (unsigned int)-1073739516;
    return (unsigned int)v2;
  }
  v6 = (unsigned int *)ExAllocatePoolWithTag(PagedPool, NumberOfBytes, 0x4B637544u);
  v7 = v6;
  ProcessHandle = v6;
  if ( v6 )
  {
    ByteOffset.QuadPart = 0i64;
    v9 = ZwReadFile(FileHandle, 0i64, 0i64, 0i64, &IoStatusBlock, v6, v5, &ByteOffset, 0i64);
    ZwClose(FileHandle);
    _mm_lfence();
    if ( v9 >= 0 )
    {
      v10 = -1073741701;
      if ( v5 >= 0x40 && *(_WORD *)v7 == 23117 )
      {
        v11 = v7[15];
        if ( v11 + 264 <= v5 )
        {
          _mm_lfence();
          v12 = (char *)v7 + v11;
          if ( *(unsigned int *)((char *)v7 + v11) == 17744 )
          {
            _mm_lfence();
            v13 = 0;
            v14 = &v12[*((unsigned __int16 *)v12 + 10)];
            if ( *((_WORD *)v12 + 3) )
            {
              while ( RtlCompareMemory(&v14[40 * v13 + 24], ".text", 5ui64) != 5 )
              {
                if ( ++v13 >= *((_WORD *)v12 + 3) )
                  goto LABEL_30;
              }
              _mm_lfence();
              v15 = *(unsigned int *)&v14[40 * v13 + 40];
              v16 = *(unsigned int *)&v14[40 * v13 + 44];
              if ( v16 + v15 <= v5 )
              {
                v17 = 0xCBF29CE484222325ui64;
                if ( *(_DWORD *)&v14[40 * v13 + 40] )
                {
                  v18 = (unsigned __int8 *)v7 + v16;
                  do
                  {
                    v19 = *v18++;
                    v17 = 0x100000001B3i64 * (v19 ^ v17);
                    --v15;
                  }
                  while ( v15 );
                  v7 = (unsigned int *)ProcessHandle;
                }
                v10 = 0;
                *v24 = v17;
              }
            }
          }
        }
      }
LABEL_30:
      ExFreePoolWithTag(v7, 0x4B637544u);
      return v10;
    }
    else
    {
      ExFreePoolWithTag(v7, 0x4B637544u);
      return (unsigned int)v9;
    }
  }
  else
  {
    ZwClose(FileHandle);
    return 3221225626i64;
  }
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


// --- Function: sub_1400019B0 ---
__int64 __fastcall sub_1400019B0(__int64 a1, __int64 a2)
{
  __int64 result; // rax
  int v3; // edx

  result = *(_QWORD *)(a2 + 8);
  v3 = *(unsigned __int8 *)(*(unsigned int *)(*(_QWORD *)(a2 + 16) + 8i64) + result + 3);
  if ( (v3 & 0xF) != 0 )
    return v3 & 0xFFFFFFF0;
  return result;
}


// --- Function: sub_140001A10 ---
__int64 sub_140001A10()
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
  byte_140004040 = v7 | 1;
  return 0i64;
}


// --- Function: sub_140001AC8 ---
__int64 sub_140001AC8()
{
  __int64 result; // rax
  void *v1; // [rsp+20h] [rbp-28h] BYREF
  int v2; // [rsp+28h] [rbp-20h]
  __int64 v3[3]; // [rsp+2Ch] [rbp-1Ch] BYREF

  result = sub_140001F4C();
  if ( (_BYTE)result )
  {
    memset(v3, 0, 12);
    v1 = &unk_140003308;
    v2 = 24;
    result = WdfLdrQueryInterface(&v1);
    if ( (int)result >= 0 )
      return (*(__int64 (__fastcall **)(void *, __int64))((char *)v3 + 4))(&unk_140004080, qword_140004630);
  }
  return result;
}


// --- Function: sub_140001B20 ---
__int64 sub_140001B20()
{
  sub_140001F60(&unk_140004080);
  return WdfVersionUnbind(&DestinationString, &unk_140004080, qword_140004630);
}


// --- Function: DriverEntry ---
NTSTATUS __stdcall DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
  sub_140006000();
  return sub_140001B7C(DriverObject);
}


// --- Function: sub_140001B7C ---
NTSTATUS __fastcall sub_140001B7C(PDRIVER_OBJECT DriverObject, const UNICODE_STRING *a2)
{
  NTSTATUS result; // eax
  int v4; // ebx
  NTSTATUS v5; // eax

  if ( !DriverObject )
    return sub_140001000(0i64);
  qword_140004638 = (__int64)DriverObject;
  *(_DWORD *)&DestinationString.Length = 34078720;
  DestinationString.Buffer = (PWSTR)&unk_140004400;
  RtlCopyUnicodeString(&DestinationString, a2);
  result = WdfVersionBind(DriverObject, &DestinationString, &unk_140004080, &qword_140004630);
  if ( result >= 0 )
  {
    qword_140004608 = *(_QWORD *)(qword_140004628 + 1608);
    v4 = sub_140001DD0(&unk_140004080);
    if ( v4 < 0 )
      goto LABEL_8;
    v4 = sub_140001D0C();
    if ( v4 < 0 )
      goto LABEL_8;
    v5 = sub_140001000(DriverObject);
    v4 = v5;
    if ( v5 < 0 )
    {
      DbgPrintEx(0x4Du, 0, "DriverEntry failed 0x%x for driver %wZ\n", (unsigned int)v5, &DestinationString);
      sub_140001AC8();
LABEL_8:
      sub_140001B20();
      return v4;
    }
    if ( *(_BYTE *)(qword_140004630 + 48) )
    {
      if ( DriverObject->DriverUnload )
        qword_140004640 = (__int64)DriverObject->DriverUnload;
      DriverObject->DriverUnload = (PDRIVER_UNLOAD)sub_140001CE0;
    }
    else if ( (*(_DWORD *)(qword_140004630 + 8) & 2) != 0 )
    {
      qword_140004608 = (__int64)sub_140001CD0;
    }
    return 0;
  }
  return result;
}


// --- Function: sub_140001CD0 ---
__int64 sub_140001CD0()
{
  return sub_140001B20();
}


// --- Function: sub_140001CE0 ---
__int64 sub_140001CE0()
{
  if ( qword_140004640 && qword_140004640 != sub_140001CE0 )
    qword_140004640();
  return sub_140001B20();
}


// --- Function: sub_140001D0C ---
__int64 sub_140001D0C()
{
  unsigned int *i; // rcx
  unsigned int *v2; // rbx
  __int64 (*v3)(void); // rax
  int v4; // [rsp+28h] [rbp-10h]

  if ( &unk_1400040D0 <= (_UNKNOWN *)qword_1400040E0 )
  {
    for ( i = (unsigned int *)qword_1400040E0; ; i = (unsigned int *)((char *)v2 + *v2) )
    {
      while ( i + 2 <= (unsigned int *)qword_1400040E0 && !*(_QWORD *)i )
        i += 2;
      if ( i >= (unsigned int *)qword_1400040E0 )
        break;
      if ( i + 10 > (unsigned int *)qword_1400040E0 || *i != 40 || (v2 = i) == 0i64 )
      {
        DbgPrintEx(0x4Du, 0, "FxGetNextObjectContextTypeInfo failed\n");
        return 3221225595i64;
      }
      v3 = (__int64 (*)(void))*((_QWORD *)i + 4);
      if ( v3 )
        *((_QWORD *)i + 3) = v3();
    }
    return 0i64;
  }
  else
  {
    v4 = -1073741701;
    DbgPrintEx(
      0x4Du,
      0,
      "FxStubInitTypes: invalid driver image, the address of symbol __KMDF_TYPE_INIT_START 0x%p is greater than the addre"
      "ss of symbol __KMDF_TYPE_INIT_END 0x%p, status 0x%x\n",
      &unk_1400040D0,
      qword_1400040E0,
      v4);
    return 3221225595i64;
  }
}


// --- Function: sub_140001DD0 ---
__int64 __fastcall sub_140001DD0(__int64 a1)
{
  unsigned int v1; // edi
  unsigned int *i; // rcx
  unsigned int *v5; // rbx
  __int64 (__fastcall *v6)(__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD), __int64, __int64, unsigned int *); // rax
  int v7; // eax
  int v8; // [rsp+28h] [rbp-20h]
  unsigned int v9; // [rsp+28h] [rbp-20h]
  int v10; // [rsp+30h] [rbp-18h]

  v1 = 0;
  if ( &unk_1400040B0 <= &unk_1400040C0 )
  {
    for ( i = (unsigned int *)&unk_1400040C0; ; i = (unsigned int *)((char *)v5 + *v5) )
    {
      while ( i + 2 <= (unsigned int *)&unk_1400040C0 && !*(_QWORD *)i )
        i += 2;
      if ( i >= (unsigned int *)&unk_1400040C0 )
        return v1;
      if ( i + 20 > (unsigned int *)&unk_1400040C0 )
        break;
      if ( *i != 80 )
        break;
      v5 = i;
      if ( !i )
        break;
      v6 = (__int64 (__fastcall *)(__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD), __int64, __int64, unsigned int *))*((_QWORD *)i + 7);
      off_1400040C8 = i;
      if ( v6 )
      {
        v7 = v6(WdfVersionBindClass, a1, qword_140004630, i);
        v1 = v7;
        if ( v7 < 0 )
        {
          v10 = v7;
          DbgPrintEx(
            0x4Du,
            0,
            "FxStubBindClasses: ClientBindClass %p, WDF_CLASS_BIND_INFO 0x%p, class %S, returned status 0x%x\n",
            *((const void **)v5 + 7),
            v5,
            *((const wchar_t **)v5 + 1),
            v10);
          return v1;
        }
      }
      else
      {
        v1 = WdfVersionBindClass(a1, qword_140004630, i);
        if ( (v1 & 0x80000000) != 0 )
        {
          v9 = v1;
          DbgPrintEx(
            0x4Du,
            0,
            "FxStubBindClasses: VersionBindClass WDF_CLASS_BIND_INFO 0x%p, class %S, returned status 0x%x\n",
            v5,
            *((const wchar_t **)v5 + 1),
            v9);
          return v1;
        }
      }
    }
    DbgPrintEx(0x4Du, 0, "FxGetNextClassBindInfo failed\n");
  }
  else
  {
    v8 = -1073741701;
    DbgPrintEx(
      0x4Du,
      0,
      "FxStubBindClasses: invalid driver image, the address of symbol __KMDF_CLASS_BIND_START 0x%p is greater than the ad"
      "dress of symbol __KMDF_CLASS_BIND_END 0x%p, status 0x%x\n",
      &unk_1400040B0,
      &unk_1400040C0,
      v8);
  }
  return 3221225595i64;
}


// --- Function: sub_140001F4C ---
bool sub_140001F4C()
{
  return off_1400040C8 != &unk_1400040B0;
}


// --- Function: sub_140001F60 ---
int __fastcall sub_140001F60(__int64 a1)
{
  void *v1; // rax
  char *v2; // rbx
  char *v4; // rdi
  void (__fastcall *v5)(__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD), __int64, __int64, char *); // rax

  v1 = &unk_1400040B0;
  v2 = (char *)&unk_1400040C0;
  if ( off_1400040C8 != &unk_1400040B0 )
  {
    v4 = (char *)off_1400040C8 + 80;
    while ( 1 )
    {
      while ( 1 )
      {
        LODWORD(v1) = (_DWORD)v2 + 8;
        if ( v2 + 8 > v4 || *(_QWORD *)v2 )
          break;
        v2 += 8;
      }
      if ( v2 < v4 )
      {
        LODWORD(v1) = (_DWORD)v2 + 80;
        if ( v2 + 80 > v4 || *(_DWORD *)v2 != 80 )
        {
LABEL_16:
          LODWORD(v1) = DbgPrintEx(0x4Du, 0, "FxGetNextClassBindInfo failed\n");
          return (int)v1;
        }
      }
      else
      {
        v2 = v4;
      }
      if ( !v2 )
        goto LABEL_16;
      if ( v2 >= v4 )
        return (int)v1;
      v5 = (void (__fastcall *)(__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD), __int64, __int64, char *))*((_QWORD *)v2 + 8);
      if ( v5 )
        v5(WdfVersionUnbindClass, a1, qword_140004630, v2);
      else
        WdfVersionUnbindClass(a1, qword_140004630, v2);
      v2 += *(unsigned int *)v2;
    }
  }
  return (int)v1;
}


// --- Function: _guard_check_icall_nop ---
void guard_check_icall_nop()
{
  ;
}


// --- Function: WdfVersionBind ---
// attributes: thunk
__int64 __fastcall WdfVersionBind(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  return __imp_WdfVersionBind(a1, a2, a3, a4);
}


// --- Function: WdfLdrQueryInterface ---
// attributes: thunk
__int64 __fastcall WdfLdrQueryInterface(__int64 a1)
{
  return __imp_WdfLdrQueryInterface(a1);
}


// --- Function: WdfVersionUnbind ---
// attributes: thunk
__int64 __fastcall WdfVersionUnbind(__int64 a1, __int64 a2, __int64 a3)
{
  return __imp_WdfVersionUnbind(a1, a2, a3);
}


// --- Function: WdfVersionBindClass ---
// attributes: thunk
__int64 __fastcall WdfVersionBindClass(__int64 a1, __int64 a2, __int64 a3)
{
  return __imp_WdfVersionBindClass(a1, a2, a3);
}


// --- Function: WdfVersionUnbindClass ---
// attributes: thunk
__int64 __fastcall WdfVersionUnbindClass(__int64 a1, __int64 a2, __int64 a3)
{
  return __imp_WdfVersionUnbindClass(a1, a2, a3);
}


// --- Function: j__guard_dispatch_icall_nop ---
// attributes: thunk
__int64 __fastcall j__guard_dispatch_icall_nop()
{
  __int64 (*v0)(void); // rax

  return v0();
}


// --- Function: sub_140002140 ---
__int64 __fastcall sub_140002140(char *a1, unsigned __int8 a2, unsigned __int64 a3)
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
    if ( (byte_140004040 & 2) != 0 && a3 >= 0x320 )
      return sub_140002280();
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


// --- Function: sub_140002280 ---
__int64 __fastcall sub_140002280(_OWORD *a1, __int64 a2, __int64 a3)
{
  __int128 v3; // xmm0
  __int64 result; // rax

  if ( (byte_140004040 & 1) == 0 )
    result = sub_140002300();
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


// --- Function: sub_140002300 ---
void sub_140002300()
{
  sub_140001A10();
}


// --- Function: sub_140006000 ---
uintptr_t sub_140006000()
{
  uintptr_t result; // rax

  if ( !_security_cookie || _security_cookie == 0x2B992DDFA232i64 )
    __fastfail(6u);
  result = ~_security_cookie;
  qword_140004008 = ~_security_cookie;
  return result;
}


