
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00103fe8)();
  }
  return iVar1;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f70)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101133) */
/* WARNING: Removing unreachable block (ram,0x0010113f) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101174) */
/* WARNING: Removing unreachable block (ram,0x00101180) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      (*(code *)PTR___cxa_finalize_00103ff8)(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: cosmic_release

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void cosmic_release(void)

{
  long lVar1;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  system("/bin/sh");
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: validate_plasma

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int validate_plasma(void)

{
  long lVar1;
  int iVar2;
  long in_FS_OFFSET;
  ssize_t i;
  ssize_t n;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  i = 0;
  do {
    if (plasma_len <= i + 1) {
      iVar2 = 1;
LAB_001012c1:
      if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return iVar2;
    }
    if ((plasma_sig[i] == '\x0f') && (plasma_sig[i + 1] == '\x05')) {
      memset(plasma_sig,0,0x200);
      plasma_len = 0;
      iVar2 = 0;
      goto LAB_001012c1;
    }
    i = i + 1;
  } while( true );
}


// Function: calibrate_rings

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void calibrate_rings(void)

{
  long lVar1;
  short sVar2;
  int iVar3;
  size_t sVar4;
  long in_FS_OFFSET;
  short index;
  int i;
  int raw;
  anon_struct_48_3_decdb330 frame;
  char idx_buf [32];
  char label [128];
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  frame.libc_anchor = (longlong)PTR_puts_00103fe0;
  frame.pie_anchor = (longlong)main;
  frame.ring_data[0] = -0x3f0011ffffffffff;
  frame.ring_data[1] = -0x3f0011fffffffffe;
  frame.ring_data[2] = -0x3f0011fffffffffd;
  frame.ring_data[3] = -0x3f0011fffffffffc;
  puts("[RING 1] Cosmic Ring Calibration Interface");
  puts(&DAT_00102040);
  memset(idx_buf,0,0x20);
  read(0,idx_buf,0x1f);
  sVar4 = strcspn(idx_buf,"\n");
  idx_buf[sVar4] = '\0';
  iVar3 = atoi(idx_buf);
  if (iVar3 < 0) {
    puts("[!] Negative indices are not permitted.");
  }
  else {
    sVar2 = (short)iVar3;
    if (sVar2 < 4) {
      printf("[*] Ring-%d energy: 0x%016llx\n",(ulong)(uint)(int)sVar2,frame.ring_data[(int)sVar2]);
    }
    else {
      puts("[!] Index out of calibration range.");
    }
    puts("    Provide a label for this ring reading:");
    memset(label,0,0x80);
    read(0,label,0x7f);
    sVar4 = strcspn(label,"\n");
    label[sVar4] = '\0';
    for (i = 0; label[i] != '\0'; i = i + 1) {
      if (label[i] == '%') {
        label[i] = '_';
      }
    }
    printf("[LOG] %s\n",label);
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: read_plasma_signature

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void read_plasma_signature(void)

{
  long lVar1;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  puts("\n[RING 3] Upload Plasma Signature (up to 256 bytes):");
  plasma_len = read(0,plasma_sig,0x100);
  if (plasma_len < 1) {
    puts("[!] No signature received.");
    plasma_len = 0;
  }
  else {
    printf("[*] Signature received (%zd bytes). Buffered in cosmic memory.\n",plasma_len);
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: inject_plasma

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void inject_plasma(void)

{
  int iVar1;
  char confirm [32];
  
  if (plasma_len == 0) {
    puts("[!] No plasma signature loaded. Aborting.");
  }
  else {
    iVar1 = validate_plasma();
    if (iVar1 == 0) {
      puts("[!] Plasma resonance failure. Signature purged.");
    }
    else {
      puts("\n[RING 3] Initiating plasma injection sequence...");
      puts("         Confirm injection key:");
      read(0,confirm,0x30);
      puts("[*] Injection acknowledged.");
    }
  }
  return;
}


// Function: setup_seccomp

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void setup_seccomp(void)

{
  long lVar1;
  int iVar2;
  long in_FS_OFFSET;
  sock_fprog prog;
  sock_filter filter [10];
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  filter[0].code = 0x20;
  filter[0].jt = '\0';
  filter[0].jf = '\0';
  filter[0].k = 4;
  filter[1].code = 0x15;
  filter[1].jt = '\x01';
  filter[1].jf = '\0';
  filter[1].k = 0xc000003e;
  filter[2].code = 6;
  filter[2].jt = '\0';
  filter[2].jf = '\0';
  filter[2].k = 0;
  filter[3].code = 0x20;
  filter[3].jt = '\0';
  filter[3].jf = '\0';
  filter[3].k = 0;
  filter[4].code = 0x15;
  filter[4].jt = '\x03';
  filter[4].jf = '\0';
  filter[4].k = 0x3b;
  filter[5].code = 0x15;
  filter[5].jt = '\x02';
  filter[5].jf = '\0';
  filter[5].k = 0x142;
  filter[6].code = 0x15;
  filter[6].jt = '\x01';
  filter[6].jf = '\0';
  filter[6].k = 0x39;
  filter[7].code = 0x15;
  filter[7].jt = '\0';
  filter[7].jf = '\x01';
  filter[7].k = 0x38;
  filter[8].code = 6;
  filter[8].jt = '\0';
  filter[8].jf = '\0';
  filter[8].k = 0;
  filter[9].code = 6;
  filter[9].jt = '\0';
  filter[9].jf = '\0';
  filter[9].k = 0x7fff0000;
  prog.len = 10;
  prog.filter = filter;
  iVar2 = prctl(0x26,1,0,0,0);
  if (iVar2 != 0) {
    perror("prctl(NO_NEW_PRIVS)");
                    /* WARNING: Subroutine does not return */
    _exit(1);
  }
  iVar2 = prctl(0x16,2,&prog);
  if (iVar2 != 0) {
    perror("prctl(SECCOMP)");
                    /* WARNING: Subroutine does not return */
    _exit(1);
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: main

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int main(void)

{
  long lVar1;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  puts("=====================================================");
  puts("   H A V O K \' S   C O S M I C   R I N G S");
  puts("=====================================================");
  puts("  Alex Summers channels the cosmic spectrum through");
  puts("  four concentric plasma rings.  Calibrate them.");
  puts("  Break them.  Claim what lies beyond.\n");
  setup_seccomp();
  puts("[*] Ring calibration pass 1 of 2:");
  calibrate_rings();
  puts("\n[*] Ring calibration pass 2 of 2:");
  calibrate_rings();
  read_plasma_signature();
  inject_plasma();
  puts(&DAT_001023f8);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

