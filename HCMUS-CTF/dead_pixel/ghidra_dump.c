
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00104ff0 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00104ff0)();
  }
  return iVar1;
}


// Function: FUN_00100360

void FUN_00100360(void)

{
  (*(code *)PTR_00104f30)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00104fe0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x001004e3) */
/* WARNING: Removing unreachable block (ram,0x001004ef) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00100524) */
/* WARNING: Removing unreachable block (ram,0x00100530) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00104fd0 != (undefined *)0x0) {
      __cxa_finalize(&__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: corrupt_fail

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* corrupt_fail() */

void corrupt_fail(void)

{
  system("/bin/echo corruption cascade: memory wiped");
                    /* WARNING: Subroutine does not return */
  exit(2);
}


// Function: wall_fail

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* wall_fail() */

void wall_fail(void)

{
  system("/bin/echo fourth wall holds: NPC_7F3A terminated");
                    /* WARNING: Subroutine does not return */
  exit(2);
}


// Function: glitch_out

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* glitch_out() */

void glitch_out(void)

{
  ostream *this;
  
  this = std::operator<<((ostream *)std::cout,">> GLITCH: Reality rejected your input.");
  std::ostream::operator<<
            (this,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  _DAT_4445414450495845 = 0;
  return;
}


// Function: corrupt_data

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* corrupt_data() */

void corrupt_data(void)

{
  ostream *poVar1;
  long in_FS_OFFSET;
  int local_24;
  int local_20;
  uint local_1c;
  uint local_18;
  int local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  render_stage = 1;
  local_20 = 0;
  while ((local_20 < 0x10 && (*(long *)(packet_log + (long)local_20 * 8) != 0))) {
    poVar1 = (ostream *)std::ostream::operator<<((ostream *)std::cout,local_20);
    poVar1 = std::operator<<(poVar1,". ");
    poVar1 = std::operator<<(poVar1,*(char **)(packet_log + (long)local_20 * 8));
    std::ostream::operator<<
              (poVar1,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8
              );
    local_20 = local_20 + 1;
  }
  std::operator<<((ostream *)std::cout,"Select packet: ");
  std::istream::operator>>((istream *)std::cin,&local_24);
  if ((local_20 < local_24) || (*(long *)(packet_log + (long)local_24 * 8) == 0)) {
    glitch_out();
  }
  else {
    local_1c = rand();
    local_18 = rand();
    local_14 = rand();
    render_budget = render_budget - local_14 % 5000;
    if ((local_1c & 1) == 0) {
      memory_cells = memory_cells + (int)local_1c % 10;
      glitch_energy = glitch_energy + (int)local_18 % 10;
      *(ulong *)(corruption_table + (long)local_24 * 8) =
           (ulong)(local_18 & 0xff) + *(long *)(corruption_table + (long)local_24 * 8);
    }
    else {
      memory_cells = memory_cells + (((int)local_1c / 10) * 10 - local_1c);
      glitch_energy = glitch_energy + (((int)local_18 / 10) * 10 - local_18);
      *(ulong *)(corruption_table + (long)local_24 * 8) =
           *(long *)(corruption_table + (long)local_24 * 8) - (ulong)(local_18 & 0xff);
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: exploit_engine

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* exploit_engine() */

void exploit_engine(void)

{
  long lVar1;
  int iVar2;
  ostream *this;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  render_stage = 2;
  this = std::operator<<((ostream *)std::cout,">> Probing engine... patch applied. -_-");
  std::ostream::operator<<
            (this,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  iVar2 = rand();
  glitch_energy = glitch_energy + ((iVar2 / 10) * 10 - iVar2);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: overflow_buffer

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* overflow_buffer() */

void overflow_buffer(void)

{
  int iVar1;
  ostream *poVar2;
  long lVar3;
  long in_FS_OFFSET;
  char *local_258 [4];
  char *local_238;
  char *local_230;
  undefined *local_228;
  char local_218 [256];
  char local_118 [264];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_258[0] = "0xDEADBEEF";
  local_258[1] = "heap_spray?";
  local_258[2] = "use-after-free";
  local_258[3] = "double_free";
  local_238 = "rop_chain";
  local_230 = "format_string";
  local_228 = &DAT_00102a8a;
  render_stage = 3;
  if (render_budget < 500) {
    poVar2 = std::operator<<((ostream *)std::cout,">> Insufficient render budget.");
    std::ostream::operator<<
              (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8
              );
    glitch_out();
  }
  else {
    render_budget = render_budget + -500;
    if (packet_index == 0x10) {
      std::operator<<((ostream *)std::cout,">> Packet log full.\n");
    }
    else {
      std::operator<<((ostream *)std::cout,">> Target address: ");
      read(0,local_218,0xff);
      std::operator<<((ostream *)std::cout,">> Payload: ");
      read(0,local_118,0xff);
      poVar2 = std::operator<<((ostream *)std::cout,"[");
      poVar2 = std::operator<<(poVar2,local_218);
      poVar2 = std::operator<<(poVar2,"]");
      std::ostream::operator<<
                (poVar2,(_func_ostream_ptr_ostream_ptr *)
                        PTR_endl<char,std_char_traits<char>>_00104fd8);
      poVar2 = std::operator<<((ostream *)std::cout,local_118);
      std::ostream::operator<<
                (poVar2,(_func_ostream_ptr_ostream_ptr *)
                        PTR_endl<char,std_char_traits<char>>_00104fd8);
      poVar2 = std::operator<<((ostream *)std::cout,">> Packet injected.");
      std::ostream::operator<<
                (poVar2,(_func_ostream_ptr_ostream_ptr *)
                        PTR_endl<char,std_char_traits<char>>_00104fd8);
      iVar1 = rand();
      if (iVar1 % 10 == 0) {
        poVar2 = std::operator<<((ostream *)std::cout,">> ACK: engine accepted the packet.");
        std::ostream::operator<<
                  (poVar2,(_func_ostream_ptr_ostream_ptr *)
                          PTR_endl<char,std_char_traits<char>>_00104fd8);
        iVar1 = rand();
        lVar3 = (long)packet_index;
        packet_index = packet_index + 1;
        *(char **)(packet_log + lVar3 * 8) = local_258[iVar1 % 6];
      }
      else {
        poVar2 = std::operator<<((ostream *)std::cout,">> No response from engine.");
        std::ostream::operator<<
                  (poVar2,(_func_ostream_ptr_ostream_ptr *)
                          PTR_endl<char,std_char_traits<char>>_00104fd8);
      }
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: escape_loop

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* escape_loop() */

void escape_loop(void)

{
  long lVar1;
  uint uVar2;
  int iVar3;
  ostream *poVar4;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  render_stage = 4;
  if (render_budget < 1000000) {
    poVar4 = std::operator<<((ostream *)std::cout,">> Not enough render cycles.");
    std::ostream::operator<<
              (poVar4,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8
              );
    glitch_out();
  }
  else {
    render_budget = render_budget + -1000000;
    uVar2 = rand();
    if ((uVar2 & 1) == 0) {
      iVar3 = rand();
      glitch_energy = glitch_energy + iVar3 % 200;
      poVar4 = std::operator<<((ostream *)std::cout,">> Loop boundary weakened!");
      std::ostream::operator<<
                (poVar4,(_func_ostream_ptr_ostream_ptr *)
                        PTR_endl<char,std_char_traits<char>>_00104fd8);
    }
    else {
      iVar3 = rand();
      glitch_energy = glitch_energy - iVar3 % 100;
      poVar4 = std::operator<<((ostream *)std::cout,">> Loop reinforced. Still inside.");
      std::ostream::operator<<
                (poVar4,(_func_ostream_ptr_ostream_ptr *)
                        PTR_endl<char,std_char_traits<char>>_00104fd8);
    }
    if (500 < glitch_energy) {
      memory_cells = memory_cells + glitch_energy + -500;
    }
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: break_wall

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* break_wall() */

void break_wall(void)

{
  int iVar1;
  ostream *poVar2;
  
  render_stage = 5;
  if (render_budget < 100000) {
    poVar2 = std::operator<<((ostream *)std::cout,">> Not enough budget to breach the fourth wall.")
    ;
    std::ostream::operator<<
              (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8
              );
    glitch_out();
  }
  else {
    render_budget = render_budget + -100000;
    iVar1 = rand();
    if ((iVar1 % 200000000 == 0) && (100000 < glitch_energy)) {
      poVar2 = std::operator<<((ostream *)std::cout,"BREACH! ");
      poVar2 = (ostream *)std::ostream::operator<<(poVar2,iVar1);
      std::ostream::operator<<
                (poVar2,(_func_ostream_ptr_ostream_ptr *)
                        PTR_endl<char,std_char_traits<char>>_00104fd8);
      escape_reality();
    }
    else {
      poVar2 = std::operator<<((ostream *)std::cout,"-_- ");
      poVar2 = (ostream *)std::ostream::operator<<(poVar2,iVar1);
      std::ostream::operator<<
                (poVar2,(_func_ostream_ptr_ostream_ptr *)
                        PTR_endl<char,std_char_traits<char>>_00104fd8);
      glitch_out();
    }
  }
  return;
}


// Function: show_stats

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* show_stats() */

void show_stats(void)

{
  ostream *poVar1;
  
  poVar1 = std::operator<<((ostream *)std::cout,"=====================");
  std::ostream::operator<<
            (poVar1,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  poVar1 = std::operator<<((ostream *)std::cout,"[Memory Integrity]: ");
  poVar1 = (ostream *)std::ostream::operator<<(poVar1,memory_cells);
  poVar1 = std::operator<<(poVar1,".");
  std::ostream::operator<<
            (poVar1,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  poVar1 = std::operator<<((ostream *)std::cout,"[Render Budget]:    ");
  poVar1 = (ostream *)std::ostream::operator<<(poVar1,render_budget);
  poVar1 = std::operator<<(poVar1,".");
  std::ostream::operator<<
            (poVar1,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  poVar1 = std::operator<<((ostream *)std::cout,"[Glitch Energy]:    ");
  poVar1 = (ostream *)std::ostream::operator<<(poVar1,glitch_energy);
  poVar1 = std::operator<<(poVar1,".");
  std::ostream::operator<<
            (poVar1,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  return;
}


// Function: show_menu

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* show_menu() */

void show_menu(void)

{
  int iVar1;
  ostream *poVar2;
  long in_FS_OFFSET;
  char local_118 [264];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  render_stage = 0;
  poVar2 = std::operator<<((ostream *)std::cout,"=====================");
  std::ostream::operator<<
            (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  poVar2 = std::operator<<((ostream *)std::cout,"1. CORRUPT DATA");
  std::ostream::operator<<
            (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  poVar2 = std::operator<<((ostream *)std::cout,"2. EXPLOIT ENGINE");
  std::ostream::operator<<
            (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  poVar2 = std::operator<<((ostream *)std::cout,"3. OVERFLOW BUFFER");
  std::ostream::operator<<
            (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  poVar2 = std::operator<<((ostream *)std::cout,"4. ESCAPE LOOP");
  std::ostream::operator<<
            (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  poVar2 = std::operator<<((ostream *)std::cout,"5. BREAK FOURTH WALL");
  std::ostream::operator<<
            (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  std::operator<<((ostream *)std::cout,"> ");
  std::operator>>((istream *)std::cin,local_118);
  iVar1 = atoi(local_118);
  if (iVar1 == 5) {
    break_wall();
  }
  else if (iVar1 < 6) {
    if (iVar1 == 4) {
      escape_loop();
    }
    else if (iVar1 < 5) {
      if (iVar1 == 3) {
        overflow_buffer();
      }
      else if (iVar1 < 4) {
        if (iVar1 == 1) {
          corrupt_data();
        }
        else if (iVar1 == 2) {
          exploit_engine();
        }
      }
    }
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: handle_pixel_death

/* handle_pixel_death(int, siginfo_t*, void*) */

void handle_pixel_death(int param_1,siginfo_t *param_2,void *param_3)

{
  if (1 < signal_count) {
                    /* WARNING: Subroutine does not return */
    exit(0xff);
  }
  signal_count = signal_count + 1;
  *(undefined8 *)((long)param_3 + 0xa8) = *(undefined8 *)(pixel_handlers + render_stage * 8);
  return;
}


// Function: handle_timeout

/* handle_timeout(int, siginfo_t*, void*) */

void handle_timeout(int param_1,siginfo_t *param_2,void *param_3)

{
                    /* WARNING: Subroutine does not return */
  exit(1);
}


// Function: escape_reality

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* escape_reality() */

void escape_reality(void)

{
  system("/bin/sh");
                    /* WARNING: Subroutine does not return */
  exit(0);
}


// Function: run_game

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* run_game() */

void run_game(void)

{
  do {
    if (memory_cells < -200) {
      glitch_out();
    }
    show_stats();
    show_menu();
  } while( true );
}


// Function: default_handler

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* default_handler() */

void default_handler(void)

{
  ostream *this;
  
  this = std::operator<<((ostream *)std::cout,">> No handler for this render stage.");
  std::ostream::operator<<
            (this,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  return;
}


// Function: init_pixel_handlers

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* init_pixel_handlers() */

void init_pixel_handlers(void)

{
  int local_c;
  
  for (local_c = 0; local_c < 0x100; local_c = local_c + 1) {
    *(code **)(pixel_handlers + (long)local_c * 8) = default_handler;
  }
  pixel_handlers._8_8_ = corrupt_fail;
  pixel_handlers._40_8_ = wall_fail;
  return;
}


// Function: print_banner

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* print_banner() */

void print_banner(void)

{
  ostream *this;
  
  this = std::operator<<((ostream *)std::cout,
                         ".....................................................................\n.  [#][#][#][#][#][#][#][#][#][#][#][#][#][#][#][#][#][#][#][#]  .\n.  [#]                                                       [#]  .\n.  [#]   DEAD PIXEL  //  NPC_7F3A  //  render_stage=NULL    [#]  .\n.  [#]                                                       [#]  .\n.  [#]   You are a corrupted NPC.                           [#]  .\n.  [#]   The engine believes you do not exist.              [#]  .\n.  [#]   Every frame is a lie.                              [#]  .\n.  [#]   Break the fourth wall. Escape the render loop.     [#]  .\n.  [#]                                                       [#]  .\n.  [#][X][#][#][#][#][#][#][#][#][#][#][#][#][#][#][#][#][#][#]  .\n.....................................................................\n"
                        );
  std::ostream::operator<<
            (this,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  return;
}


// Function: main

undefined8 main(void)

{
  ostream *this;
  long in_FS_OFFSET;
  ushort local_ae;
  int local_ac;
  sigaction local_a8;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  print_banner();
  alarm(300);
  init_pixel_handlers();
  local_ae = 0;
  local_ac = open("/dev/urandom",0);
  read(local_ac,&local_ae,2);
  close(local_ac);
  srand((uint)local_ae);
  memset(&local_a8,0,0x98);
  local_a8.sa_flags = 4;
  local_a8.__sigaction_handler.sa_handler = handle_pixel_death;
  sigaction(0xb,&local_a8,(sigaction *)0x0);
  memset(&local_a8,0,0x98);
  local_a8.sa_flags = 4;
  local_a8.__sigaction_handler.sa_handler = handle_timeout;
  sigaction(0xe,&local_a8,(sigaction *)0x0);
  this = std::operator<<((ostream *)std::cout,
                         "WARNING: Unauthorized process detected in render pipeline.");
  std::ostream::operator<<
            (this,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00104fd8);
  run_game();
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}


// Function: operator>>

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* std::istream& std::TEMPNAMEPLACEHOLDERVALUE(std::istream&, char*) */

istream * std::operator>>(istream *param_1,char *param_2)

{
  std::__istream_extract(param_1,param_2,0x7fffffffffffffff);
  return param_1;
}


// Function: _fini

void _fini(void)

{
  return;
}

