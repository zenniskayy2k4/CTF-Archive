
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00301fd0 != (undefined *)0x0) {
    iVar1 = __gmon_start__();
  }
  return iVar1;
}


// Function: FUN_00100800

void FUN_00100800(void)

{
  (*(code *)PTR_00301fa0)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  __libc_start_main(main,param_2,&stack0x00000008,__libc_csu_init,__libc_csu_fini,param_1,auStack_8)
  ;
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x0010089b) */
/* WARNING: Removing unreachable block (ram,0x001008a7) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x001008e8) */
/* WARNING: Removing unreachable block (ram,0x001008f4) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_7594 == '\0') {
    if (PTR___cxa_finalize_00301ff8 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_7594 = '\x01';
  }
  return;
}


// Function: frame_dummy

void frame_dummy(void)

{
  if ((__JCR_END__ != 0) && (PTR__Jv_RegisterClasses_00301fe8 != (undefined *)0x0)) {
    (*(code *)PTR__Jv_RegisterClasses_00301fe8)();
    register_tm_clones();
    return;
  }
  register_tm_clones();
  return;
}


// Function: finalize_note

void finalize_note(void)

{
  return;
}


// Function: bootstrap_state

/* WARNING: Removing unreachable block (ram,0x001009a0) */

void bootstrap_state(void)

{
  return;
}


// Function: submit_note

void submit_note(void)

{
  long in_FS_OFFSET;
  undefined1 local_58 [72];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  write(1,"Input log entry: ",0x11);
  read(0,local_58,0x40);
  write(1,"[LOG] Entry received: ",0x16);
  write(1,local_58,0x58);
  write(1,&DAT_00100ced,1);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: review_note

void review_note(void)

{
  long in_FS_OFFSET;
  undefined1 local_38 [32];
  code *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_18 = finalize_note;
  write(1,"Input processing note: ",0x17);
  read(0,local_38,0x20);
  write(1,"[PROC] Processing: ",0x13);
  write(1,local_38,0x30);
  write(1,&DAT_00100ced,1);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: finalize_entry

void finalize_entry(void)

{
  long in_FS_OFFSET;
  undefined1 auStack_50 [64];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  write(1,"Send final payload: ",0x14);
  read(0,auStack_50,400);
  write(1,"[VULN] Done.\n",0xd);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: main

undefined8 main(void)

{
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  bootstrap_state();
  write(1,"=== Womp Womp v1.0 ===\n",0x17);
  write(1,"[1] Submit log entry\n",0x15);
  write(1,"[2] Process log entry\n",0x16);
  submit_note();
  review_note();
  finalize_entry();
  return 0;
}


// Function: __libc_csu_init

void __libc_csu_init(EVP_PKEY_CTX *param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  
  _init(param_1);
  lVar1 = 0;
  do {
    (*(code *)(&__frame_dummy_init_array_entry)[lVar1])((ulong)param_1 & 0xffffffff,param_2,param_3)
    ;
    lVar1 = lVar1 + 1;
  } while (lVar1 != 1);
  return;
}


// Function: __libc_csu_fini

void __libc_csu_fini(void)

{
  return;
}


// Function: _fini

void _fini(void)

{
  return;
}



                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined finalize_note()
             undefined         <UNASSIGNED>   <RETURN>
                             finalize_note                                   XREF[4]:     review_note:00100a6a(*), 
                                                                                          review_note:00100a71(*), 
                                                                                          00100da0, 00100e58(*)  
        00100980 55              PUSH       RBP
        00100981 48 89 e5        MOV        RBP,RSP
        00100984 90              NOP
        00100985 5d              POP        RBP
        00100986 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined bootstrap_state()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     0010098f(W), 
                                                                                                   00100997(R)  
                             bootstrap_state                                 XREF[3]:     main:00100bd4(c), 00100da8, 
                                                                                          00100e78(*)  
        00100987 55              PUSH       RBP
        00100988 48 89 e5        MOV        RBP,RSP
        0010098b 48 83 ec 10     SUB        RSP,0x10
        0010098f 48 c7 45        MOV        qword ptr [RBP + local_10],0x1
                 f8 01 00 
                 00 00
        00100997 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        0010099b 48 85 c0        TEST       RAX,RAX
        0010099e 75 14           JNZ        LAB_001009b4
        001009a0 ba 00 00        MOV        EDX,0x0
                 00 00
        001009a5 be 00 00        MOV        ESI,0x0
                 00 00
        001009aa bf 00 00        MOV        EDI,0x0
                 00 00
        001009af e8 84 fe        CALL       <EXTERNAL>::emit_report                          undefined emit_report()
                 ff ff
                             LAB_001009b4                                    XREF[1]:     0010099e(j)  
        001009b4 90              NOP
        001009b5 c9              LEAVE
        001009b6 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined submit_note()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     001009c8(W), 
                                                                                                   00100a3d(R)  
             undefined         Stack[-0x58]:1 local_58                                XREF[2]:     001009e4(*), 
                                                                                                   00100a10(*)  
                             submit_note                                     XREF[3]:     main:00100c1b(c), 00100db0, 
                                                                                          00100e98(*)  
        001009b7 55              PUSH       RBP
        001009b8 48 89 e5        MOV        RBP,RSP
        001009bb 48 83 ec 50     SUB        RSP,0x50
        001009bf 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001009c8 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        001009cc 31 c0           XOR        EAX,EAX
        001009ce ba 11 00        MOV        EDX,0x11
                 00 00
        001009d3 48 8d 35        LEA        RSI,[s_Input_log_entry:_00100cc4]                = "Input log entry: "
                 ea 02 00 00
        001009da bf 01 00        MOV        EDI,0x1
                 00 00
        001009df e8 2c fe        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        001009e4 48 8d 45 b0     LEA        RAX=>local_58,[RBP + -0x50]
        001009e8 ba 40 00        MOV        EDX,0x40
                 00 00
        001009ed 48 89 c6        MOV        RSI,RAX
        001009f0 bf 00 00        MOV        EDI,0x0
                 00 00
        001009f5 e8 26 fe        CALL       <EXTERNAL>::read                                 ssize_t read(int __fd, void * __
                 ff ff
        001009fa ba 16 00        MOV        EDX,0x16
                 00 00
        001009ff 48 8d 35        LEA        RSI,[s_[LOG]_Entry_received:_00100cd6]           = "[LOG] Entry received: "
                 d0 02 00 00
        00100a06 bf 01 00        MOV        EDI,0x1
                 00 00
        00100a0b e8 00 fe        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100a10 48 8d 45 b0     LEA        RAX=>local_58,[RBP + -0x50]
        00100a14 ba 58 00        MOV        EDX,0x58
                 00 00
        00100a19 48 89 c6        MOV        RSI,RAX
        00100a1c bf 01 00        MOV        EDI,0x1
                 00 00
        00100a21 e8 ea fd        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100a26 ba 01 00        MOV        EDX,0x1
                 00 00
        00100a2b 48 8d 35        LEA        RSI,[DAT_00100ced]                               = 0Ah
                 bb 02 00 00
        00100a32 bf 01 00        MOV        EDI,0x1
                 00 00
        00100a37 e8 d4 fd        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100a3c 90              NOP
        00100a3d 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00100a41 64 48 33        XOR        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00100a4a 74 05           JZ         LAB_00100a51
        00100a4c e8 c7 fd        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00100a51                                    XREF[1]:     00100a4a(j)  
        00100a51 c9              LEAVE
        00100a52 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined review_note()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00100a64(W), 
                                                                                                   00100ae4(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[1]:     00100a71(W)  
             undefined         Stack[-0x38]:1 local_38                                XREF[2]:     00100a8b(*), 
                                                                                                   00100ab7(*)  
                             review_note                                     XREF[3]:     main:00100c20(c), 00100db8, 
                                                                                          00100eb8(*)  
        00100a53 55              PUSH       RBP
        00100a54 48 89 e5        MOV        RBP,RSP
        00100a57 48 83 ec 30     SUB        RSP,0x30
        00100a5b 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00100a64 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00100a68 31 c0           XOR        EAX,EAX
        00100a6a 48 8d 05        LEA        RAX,[finalize_note]
                 0f ff ff ff
        00100a71 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX=>finalize_note
        00100a75 ba 17 00        MOV        EDX,0x17
                 00 00
        00100a7a 48 8d 35        LEA        RSI,[s_Input_processing_note:_00100cef]          = "Input processing note: "
                 6e 02 00 00
        00100a81 bf 01 00        MOV        EDI,0x1
                 00 00
        00100a86 e8 85 fd        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100a8b 48 8d 45 d0     LEA        RAX=>local_38,[RBP + -0x30]
        00100a8f ba 20 00        MOV        EDX,0x20
                 00 00
        00100a94 48 89 c6        MOV        RSI,RAX
        00100a97 bf 00 00        MOV        EDI,0x0
                 00 00
        00100a9c e8 7f fd        CALL       <EXTERNAL>::read                                 ssize_t read(int __fd, void * __
                 ff ff
        00100aa1 ba 13 00        MOV        EDX,0x13
                 00 00
        00100aa6 48 8d 35        LEA        RSI,[s_[PROC]_Processing:_00100d07]              = "[PROC] Processing: "
                 5a 02 00 00
        00100aad bf 01 00        MOV        EDI,0x1
                 00 00
        00100ab2 e8 59 fd        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100ab7 48 8d 45 d0     LEA        RAX=>local_38,[RBP + -0x30]
        00100abb ba 30 00        MOV        EDX,0x30
                 00 00
        00100ac0 48 89 c6        MOV        RSI,RAX
        00100ac3 bf 01 00        MOV        EDI,0x1
                 00 00
        00100ac8 e8 43 fd        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100acd ba 01 00        MOV        EDX,0x1
                 00 00
        00100ad2 48 8d 35        LEA        RSI,[DAT_00100ced]                               = 0Ah
                 14 02 00 00
        00100ad9 bf 01 00        MOV        EDI,0x1
                 00 00
        00100ade e8 2d fd        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100ae3 90              NOP
        00100ae4 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00100ae8 64 48 33        XOR        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00100af1 74 05           JZ         LAB_00100af8
        00100af3 e8 20 fd        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00100af8                                    XREF[1]:     00100af1(j)  
        00100af8 c9              LEAVE
        00100af9 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined finalize_entry()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00100b0b(W), 
                                                                                                   00100b60(R)  
             undefined8        Stack[-0x58]:8 local_58                                XREF[2]:     00100b27(W), 
                                                                                                   00100b2f(*)  
                             finalize_entry                                  XREF[3]:     main:00100c25(c), 00100dc0, 
                                                                                          00100ed8(*)  
        00100afa 55              PUSH       RBP
        00100afb 48 89 e5        MOV        RBP,RSP
        00100afe 48 83 ec 50     SUB        RSP,0x50
        00100b02 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00100b0b 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00100b0f 31 c0           XOR        EAX,EAX
        00100b11 ba 14 00        MOV        EDX,0x14
                 00 00
        00100b16 48 8d 35        LEA        RSI,[s_Send_final_payload:_00100d1b]             = "Send final payload: "
                 fe 01 00 00
        00100b1d bf 01 00        MOV        EDI,0x1
                 00 00
        00100b22 e8 e9 fc        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100b27 48 c7 45        MOV        qword ptr [RBP + local_58],0x0
                 b0 00 00 
                 00 00
        00100b2f 48 8d 45 b0     LEA        RAX=>local_58,[RBP + -0x50]
        00100b33 48 83 c0 08     ADD        RAX,0x8
        00100b37 ba 90 01        MOV        EDX,0x190
                 00 00
        00100b3c 48 89 c6        MOV        RSI,RAX
        00100b3f bf 00 00        MOV        EDI,0x0
                 00 00
        00100b44 e8 d7 fc        CALL       <EXTERNAL>::read                                 ssize_t read(int __fd, void * __
                 ff ff
        00100b49 ba 0d 00        MOV        EDX,0xd
                 00 00
        00100b4e 48 8d 35        LEA        RSI,[s_[VULN]_Done._00100d30]                    = "[VULN] Done.\n"
                 db 01 00 00
        00100b55 bf 01 00        MOV        EDI,0x1
                 00 00
        00100b5a e8 b1 fc        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100b5f 90              NOP
        00100b60 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00100b64 64 48 33        XOR        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00100b6d 74 05           JZ         LAB_00100b74
        00100b6f e8 a4 fc        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00100b74                                    XREF[1]:     00100b6d(j)  
        00100b74 c9              LEAVE
        00100b75 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined main()
             undefined         <UNASSIGNED>   <RETURN>
                             main                                            XREF[4]:     Entry Point(*), 
                                                                                          _start:0010086d(*), 00100dc8, 
                                                                                          00100ef8(*)  
        00100b76 55              PUSH       RBP
        00100b77 48 89 e5        MOV        RBP,RSP
        00100b7a 48 8b 05        MOV        RAX,qword ptr [stdout]
                 9f 14 20 00
        00100b81 b9 00 00        MOV        ECX,0x0
                 00 00
        00100b86 ba 02 00        MOV        EDX,0x2
                 00 00
        00100b8b be 00 00        MOV        ESI,0x0
                 00 00
        00100b90 48 89 c7        MOV        RDI,RAX
        00100b93 e8 a8 fc        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        00100b98 48 8b 05        MOV        RAX,qword ptr [stdin]
                 91 14 20 00
        00100b9f b9 00 00        MOV        ECX,0x0
                 00 00
        00100ba4 ba 02 00        MOV        EDX,0x2
                 00 00
        00100ba9 be 00 00        MOV        ESI,0x0
                 00 00
        00100bae 48 89 c7        MOV        RDI,RAX
        00100bb1 e8 8a fc        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        00100bb6 48 8b 05        MOV        RAX,qword ptr [stderr]
                 83 14 20 00
        00100bbd b9 00 00        MOV        ECX,0x0
                 00 00
        00100bc2 ba 02 00        MOV        EDX,0x2
                 00 00
        00100bc7 be 00 00        MOV        ESI,0x0
                 00 00
        00100bcc 48 89 c7        MOV        RDI,RAX
        00100bcf e8 6c fc        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        00100bd4 e8 ae fd        CALL       bootstrap_state                                  undefined bootstrap_state()
                 ff ff
        00100bd9 ba 17 00        MOV        EDX,0x17
                 00 00
        00100bde 48 8d 35        LEA        RSI,[s_===_Womp_Womp_v1.0_===_00100d3e]          = "=== Womp Womp v1.0 ===\n"
                 59 01 00 00
        00100be5 bf 01 00        MOV        EDI,0x1
                 00 00
        00100bea e8 21 fc        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100bef ba 15 00        MOV        EDX,0x15
                 00 00
        00100bf4 48 8d 35        LEA        RSI,[s_[1]_Submit_log_entry_00100d56]            = "[1] Submit log entry\n"
                 5b 01 00 00
        00100bfb bf 01 00        MOV        EDI,0x1
                 00 00
        00100c00 e8 0b fc        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100c05 ba 16 00        MOV        EDX,0x16
                 00 00
        00100c0a 48 8d 35        LEA        RSI,[s_[2]_Process_log_entry_00100d6c]           = "[2] Process log entry\n"
                 5b 01 00 00
        00100c11 bf 01 00        MOV        EDI,0x1
                 00 00
        00100c16 e8 f5 fb        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        00100c1b e8 97 fd        CALL       submit_note                                      undefined submit_note()
                 ff ff
        00100c20 e8 2e fe        CALL       review_note                                      undefined review_note()
                 ff ff
        00100c25 e8 d0 fe        CALL       finalize_entry                                   undefined finalize_entry()
                 ff ff
        00100c2a b8 00 00        MOV        EAX,0x0
                 00 00
        00100c2f 5d              POP        RBP
        00100c30 c3              RET
        00100c31 66              ??         66h    f
        00100c32 2e              ??         2Eh    .
        00100c33 0f              ??         0Fh
        00100c34 1f              ??         1Fh
        00100c35 84              ??         84h
        00100c36 00              ??         00h
        00100c37 00              ??         00h
        00100c38 00              ??         00h
        00100c39 00              ??         00h
        00100c3a 00              ??         00h
        00100c3b 0f              ??         0Fh
        00100c3c 1f              ??         1Fh
        00100c3d 44              ??         44h    D
        00100c3e 00              ??         00h
        00100c3f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined __libc_csu_init()
             undefined         <UNASSIGNED>   <RETURN>
                             __libc_csu_init                                 XREF[4]:     Entry Point(*), 
                                                                                          _start:00100866(*), 00100dd0, 
                                                                                          00100f18(*)  
        00100c40 41 57           PUSH       R15
        00100c42 41 56           PUSH       R14
        00100c44 41 89 ff        MOV        R15D,EDI
        00100c47 41 55           PUSH       R13
        00100c49 41 54           PUSH       R12
        00100c4b 4c 8d 25        LEA        R12,[__frame_dummy_init_array_entry]             = 00100950
                 46 11 20 00
        00100c52 55              PUSH       RBP
        00100c53 48 8d 2d        LEA        RBP,[__do_global_dtors_aux_fini_array_entry]     = 00100910
                 46 11 20 00
        00100c5a 53              PUSH       RBX
        00100c5b 49 89 f6        MOV        R14,RSI
        00100c5e 49 89 d5        MOV        R13,RDX
        00100c61 4c 29 e5        SUB        RBP,R12
        00100c64 48 83 ec 08     SUB        RSP,0x8
        00100c68 48 c1 fd 03     SAR        RBP,0x3
        00100c6c e8 6f fb        CALL       _init                                            int _init(EVP_PKEY_CTX * ctx)
                 ff ff
        00100c71 48 85 ed        TEST       RBP,RBP
        00100c74 74 20           JZ         LAB_00100c96
        00100c76 31 db           XOR        EBX,EBX
        00100c78 0f 1f 84        NOP        dword ptr [RAX + RAX*0x1]
                 00 00 00 
                 00 00
                             LAB_00100c80                                    XREF[1]:     00100c94(j)  
        00100c80 4c 89 ea        MOV        RDX,R13
        00100c83 4c 89 f6        MOV        RSI,R14
        00100c86 44 89 ff        MOV        EDI,R15D
        00100c89 41 ff 14 dc     CALL       qword ptr [R12 + RBX*0x8]=>->frame_dummy         undefined __do_global_dtors_aux()
                                                                                             undefined frame_dummy()
                                                                                             = 00100950
                                                                                             = 00100910
        00100c8d 48 83 c3 01     ADD        RBX,0x1
        00100c91 48 39 eb        CMP        RBX,RBP
        00100c94 75 ea           JNZ        LAB_00100c80
                             LAB_00100c96                                    XREF[1]:     00100c74(j)  
        00100c96 48 83 c4 08     ADD        RSP,0x8
        00100c9a 5b              POP        RBX
        00100c9b 5d              POP        RBP
        00100c9c 41 5c           POP        R12
        00100c9e 41 5d           POP        R13
        00100ca0 41 5e           POP        R14
        00100ca2 41 5f           POP        R15
        00100ca4 c3              RET
        00100ca5 90              ??         90h
        00100ca6 66              ??         66h    f
        00100ca7 2e              ??         2Eh    .
        00100ca8 0f              ??         0Fh
        00100ca9 1f              ??         1Fh
        00100caa 84              ??         84h
        00100cab 00              ??         00h
        00100cac 00              ??         00h
        00100cad 00              ??         00h
        00100cae 00              ??         00h
        00100caf 00              ??         00h
