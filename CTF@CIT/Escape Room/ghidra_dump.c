undefined8 main(void)

{
  char cVar1;
  bool bVar2;
  istream *piVar3;
  long in_FS_OFFSET;
  string local_48 [40];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  touchVisibleProtections();
  std::operator<<((ostream *)std::cout,"Booting Room 7B egress terminal...\n");
  std::operator<<((ostream *)std::cout,
                  "Tip: maintenance logs may be dirty, reflected, or rotated.\n");
  do {
    printMenu();
    std::__cxx11::string::string(local_48);
                    /* try { // try from 00409a08 to 00409bc0 has its CatchHandler @ 00409bf2 */
    piVar3 = std::getline<>((istream *)&std::cin,local_48);
    cVar1 = std::ios::operator!((ios *)(piVar3 + *(long *)(*(long *)piVar3 + -0x18)));
    if (cVar1 == '\0') {
      bVar2 = std::operator==(local_48,"1");
      if (bVar2) {
        readFacilityLog();
      }
      else {
        bVar2 = std::operator==(local_48,"2");
        if (bVar2) {
          toggleLights();
        }
        else {
          bVar2 = std::operator==(local_48,"3");
          if (bVar2) {
            cycleVentRoute();
          }
          else {
            bVar2 = std::operator==(local_48,"4");
            if (bVar2) {
              rotateCameraBus();
            }
            else {
              bVar2 = std::operator==(local_48,"5");
              if (bVar2) {
                applyDoorPatch();
              }
              else {
                bVar2 = std::operator==(local_48,"6");
                if (bVar2) {
                  toggleBatteryBridge();
                }
                else {
                  bVar2 = std::operator==(local_48,"7");
                  if (bVar2) {
                    maintenanceConsole();
                  }
                  else {
                    bVar2 = std::operator==(local_48,"8");
                    if (bVar2) {
                      enterOverrideToken();
                    }
                    else {
                      bVar2 = std::operator==(local_48,"9");
                      if (bVar2) {
                        showStatus();
                      }
                      else {
                        bVar2 = std::operator==(local_48,"0");
                        if (bVar2) {
                          std::operator<<((ostream *)std::cout,"Terminal shutting down.\n");
                          bVar2 = false;
                          goto LAB_00409bc6;
                        }
                        std::operator<<((ostream *)std::cout,"Unknown selection.\n");
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
      bVar2 = true;
    }
    else {
      bVar2 = false;
    }
LAB_00409bc6:
    std::__cxx11::string::~string(local_48);
    if (!bVar2) {
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
        return 0;
      }
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
  } while( true );
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* printMenu() */

void printMenu(void)

{
  std::operator<<((ostream *)std::cout,"\n=====================================\n");
  std::operator<<((ostream *)std::cout,"  ROOM 7B EGRESS TERMINAL / v2.4.1\n");
  std::operator<<((ostream *)std::cout,"=====================================\n");
  std::operator<<((ostream *)std::cout,"1. read facility log\n");
  std::operator<<((ostream *)std::cout,"2. toggle hallway lights\n");
  std::operator<<((ostream *)std::cout,"3. cycle ventilation route\n");
  std::operator<<((ostream *)std::cout,"4. rotate camera bus\n");
  std::operator<<((ostream *)std::cout,"5. apply door-control patch\n");
  std::operator<<((ostream *)std::cout,"6. toggle emergency battery bridge\n");
  std::operator<<((ostream *)std::cout,"7. maintenance shell\n");
  std::operator<<((ostream *)std::cout,"8. enter door override token\n");
  std::operator<<((ostream *)std::cout,"9. status\n");
  std::operator<<((ostream *)std::cout,"0. quit\n");
  std::operator<<((ostream *)std::cout,"=====================================\n");
  std::operator<<((ostream *)std::cout,"> ");
  return;
}


/* WARNING: Removing unreachable block (ram,0x00407c71) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* touchVisibleProtections() */

void touchVisibleProtections(void)

{
  return;
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* readFacilityLog() */

void readFacilityLog(void)

{
  int iVar1;
  ostream *poVar2;
  string *psVar3;
  long in_FS_OFFSET;
  allocator local_89;
  ulong local_88;
  allocator *local_80;
  string local_78 [32];
  string local_58 [40];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (readFacilityLog()::logs == '\0') {
    iVar1 = __cxa_guard_acquire(&readFacilityLog()::logs);
    if (iVar1 != 0) {
      local_80 = &local_89;
                    /* try { // try from 00408241 to 004082b3 has its CatchHandler @ 00408587 */
      std::__cxx11::string::string<>
                ((string *)readFacilityLog()::logs,
                 "[ops/07] Corridor override refuses to arm while hallway lights are ON.",&local_89)
      ;
      std::__cxx11::string::string<>
                ((string *)(readFacilityLog()::logs + 0x20),
                 "[maint/11] East bypass keeps enough pressure in the service hatch to avoid feedbac k."
                 ,&local_89);
      std::__cxx11::string::string<>
                ((string *)(readFacilityLog()::logs + 0x40),
                 "[cam/03] Camera bus 3 loses sight of the mirror relay for 4.2 seconds each sweep."
                 ,&local_89);
      std::__cxx11::string::string<>
                (local_78,"[patch/02] Apply the door patch twice. The third write trips watchdog.",
                 &local_89);
                    /* try { // try from 004082be to 004082e7 has its CatchHandler @ 00408576 */
      reverseCopy((string *)(readFacilityLog()::logs + 0x60));
      std::__cxx11::string::string<>(local_58,"[svc/01] Mirror first. Then hush.",&local_89);
      rot13Copy(0x5dace0,local_58);
                    /* try { // try from 00408313 to 00408317 has its CatchHandler @ 00408565 */
      std::__cxx11::string::string<>
                ((string *)(readFacilityLog()::logs + 0xa0),
                 "[power/06] Bridge emergency battery before maintenance work or the speaker amp bro wns out."
                 ,&local_89);
      __cxa_atexit(std::array<>::~array,readFacilityLog()::logs,&__dso_handle);
      __cxa_guard_release(&readFacilityLog()::logs);
      std::__cxx11::string::~string(local_58);
      std::__cxx11::string::~string(local_78);
      std::__new_allocator<char>::~__new_allocator((__new_allocator<char> *)&local_89);
    }
  }
  local_88 = DAT_005d90f8 % 6;
  poVar2 = std::operator<<((ostream *)std::cout,"\n--- facility log slot ");
  poVar2 = (ostream *)std::ostream::operator<<(poVar2,local_88);
  std::operator<<(poVar2," ---\n");
  psVar3 = (string *)std::array<>::operator[]((array<> *)readFacilityLog()::logs,local_88);
  poVar2 = std::operator<<((ostream *)std::cout,psVar3);
  std::operator<<(poVar2,"\n");
  if ((DAT_005d90f1 != '\0') && (local_88 == 3)) {
    poVar2 = std::operator<<((ostream *)std::cout,"[inspection] reflected parse: ");
    std::array<>::operator[]((array<> *)readFacilityLog()::logs,local_88);
    reverseCopy(local_58);
                    /* try { // try from 00408467 to 00408480 has its CatchHandler @ 004085f8 */
    poVar2 = std::operator<<(poVar2,local_58);
    std::operator<<(poVar2,"\n");
    std::__cxx11::string::~string(local_58);
  }
  if ((DAT_005d90f1 != '\0') && (local_88 == 4)) {
    poVar2 = std::operator<<((ostream *)std::cout,"[inspection] decoded service note: ");
    psVar3 = (string *)std::array<>::operator[]((array<> *)readFacilityLog()::logs,local_88);
    std::__cxx11::string::string(local_78,psVar3);
    rot13Copy(local_58,local_78);
                    /* try { // try from 00408508 to 00408521 has its CatchHandler @ 00408626 */
    poVar2 = std::operator<<(poVar2,local_58);
    std::operator<<(poVar2,"\n");
    std::__cxx11::string::~string(local_58);
    std::__cxx11::string::~string(local_78);
  }
  DAT_005d90f8 = DAT_005d90f8 + 1;
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* toggleLights() */

void toggleLights(void)

{
  ostream *poVar1;
  char *pcVar2;
  
  g_state = g_state ^ 1;
  poVar1 = std::operator<<((ostream *)std::cout,"[lights] hallway lights now ");
  if (g_state == 0) {
    pcVar2 = "OFF";
  }
  else {
    pcVar2 = "ON";
  }
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,".\n");
  return;
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* cycleVentRoute() */

void cycleVentRoute(void)

{
  ostream *poVar1;
  char *pcVar2;
  
  DAT_005d90e4 = (DAT_005d90e4 + 1) % 3;
  poVar1 = std::operator<<((ostream *)std::cout,"[vents] rerouted to ");
  pcVar2 = (char *)ventName(DAT_005d90e4);
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,".\n");
  return;
}


/* ventName(int) */

char * ventName(int param_1)

{
  if (param_1 == 2) {
    return "purge stack";
  }
  if (param_1 < 3) {
    if (param_1 == 0) {
      return "north shaft";
    }
    if (param_1 == 1) {
      return "east bypass";
    }
  }
  return "unknown";
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* rotateCameraBus() */

void rotateCameraBus(void)

{
  ostream *poVar1;
  char *pcVar2;
  
  DAT_005d90e8 = (DAT_005d90e8 + 1) % 4;
  poVar1 = std::operator<<((ostream *)std::cout,"[cameras] switched to ");
  pcVar2 = (char *)cameraName(DAT_005d90e8);
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,".\n");
  return;
}


/* cameraName(int) */

char * cameraName(int param_1)

{
  if (param_1 == 3) {
    return "bus 3 / mirror relay";
  }
  if (param_1 < 4) {
    if (param_1 == 2) {
      return "bus 2 / vault";
    }
    if (param_1 < 3) {
      if (param_1 == 0) {
        return "bus 0 / foyer";
      }
      if (param_1 == 1) {
        return "bus 1 / corridor";
      }
    }
  }
  return "unknown";
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* applyDoorPatch() */

void applyDoorPatch(void)

{
  DAT_005d90ec = (DAT_005d90ec + 1) % 4;
  if (DAT_005d90ec == 0) {
    std::operator<<((ostream *)std::cout,"[door] patch stack rolled over to clean state.\n");
  }
  else if (DAT_005d90ec == 1) {
    std::operator<<((ostream *)std::cout,"[door] patch layer 1 accepted.\n");
  }
  else if (DAT_005d90ec == 2) {
    std::operator<<((ostream *)std::cout,
                    "[door] patch layer 2 accepted. controller timing looks stable.\n");
  }
  else {
    std::operator<<((ostream *)std::cout,
                    "[door] warning: third patch tripped watchdog shadow buffer.\n");
  }
  return;
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* toggleBatteryBridge() */

void toggleBatteryBridge(void)

{
  ostream *poVar1;
  char *pcVar2;
  
  DAT_005d90f0 = DAT_005d90f0 ^ 1;
  poVar1 = std::operator<<((ostream *)std::cout,"[power] emergency battery bridge ");
  if (DAT_005d90f0 == 0) {
    pcVar2 = "DISENGAGED";
  }
  else {
    pcVar2 = "ENGAGED";
  }
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,".\n");
  return;
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* maintenanceConsole() */

void maintenanceConsole(void)

{
  char cVar1;
  bool bVar2;
  istream *piVar3;
  ostream *poVar4;
  long in_FS_OFFSET;
  allocator local_b9;
  allocator *local_b8;
  allocator *local_b0;
  string local_a8 [32];
  string local_88 [32];
  string local_68 [32];
  string local_48 [40];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  std::operator<<((ostream *)std::cout,"\n[maintenance shell]\n");
  std::operator<<((ostream *)std::cout,"commands: help, mirror, hush, decode, reset, back\n");
  do {
    std::operator<<((ostream *)std::cout,"svc> ");
    std::__cxx11::string::string(local_a8);
                    /* try { // try from 0040898b to 00408bf4 has its CatchHandler @ 00408eb2 */
    piVar3 = std::getline<>((istream *)&std::cin,local_a8);
    cVar1 = std::ios::operator!((ios *)(piVar3 + *(long *)(*(long *)piVar3 + -0x18)));
    if (cVar1 == '\0') {
      bVar2 = std::operator==(local_a8,"back");
      if (bVar2) {
        bVar2 = false;
      }
      else {
        bVar2 = std::operator==(local_a8,"help");
        if (bVar2) {
          std::operator<<((ostream *)std::cout,"mirror -> attempt to arm inspection relay\n");
          std::operator<<((ostream *)std::cout,
                          "hush   -> mute alarm speaker if the room is staged correctly\n");
          std::operator<<((ostream *)std::cout,
                          "decode -> print decoded maintenance hints when available\n");
          std::operator<<((ostream *)std::cout,"reset  -> drop maintenance-only flags\n");
        }
        else {
          bVar2 = std::operator==(local_a8,"mirror");
          if (bVar2) {
            if (DAT_005d90e8 == 3) {
              DAT_005d90f1 = '\x01';
              std::operator<<((ostream *)std::cout,
                              "[svc] mirror relay aligned. inspection mode enabled.\n");
            }
            else {
              std::operator<<((ostream *)std::cout,
                              "[svc] mirror relay unreachable from current camera bus.\n");
            }
          }
          else {
            bVar2 = std::operator==(local_a8,"hush");
            if (bVar2) {
              if (DAT_005d90f0 == '\x01') {
                if (g_state == '\0') {
                  if (DAT_005d90e4 == 1) {
                    if (DAT_005d90f1 == '\x01') {
                      DAT_005d90f2 = 1;
                      std::operator<<((ostream *)std::cout,"[svc] alarm speaker muted.\n");
                    }
                    else {
                      std::operator<<((ostream *)std::cout,
                                      "[svc] hush rejected: mirror relay not armed.\n");
                    }
                  }
                  else {
                    std::operator<<((ostream *)std::cout,
                                    "[svc] hush rejected: airflow noise too high on current vent rou te.\n"
                                   );
                  }
                }
                else {
                  std::operator<<((ostream *)std::cout,
                                  "[svc] hush rejected: corridor glare is saturating the speaker sen sor.\n"
                                 );
                }
              }
              else {
                std::operator<<((ostream *)std::cout,
                                "[svc] hush rejected: bridge the emergency battery first.\n");
              }
            }
            else {
              bVar2 = std::operator==(local_a8,"decode");
              if (bVar2) {
                poVar4 = std::operator<<((ostream *)std::cout,"[decode] ");
                local_b8 = &local_b9;
                    /* try { // try from 00408c20 to 00408c24 has its CatchHandler @ 00408e5f */
                std::__cxx11::string::string<>
                          (local_88,
                           "[patch/02] Apply the door patch twice. The third write trips watchdog.",
                           &local_b9);
                    /* try { // try from 00408c33 to 00408c37 has its CatchHandler @ 00408e4e */
                reverseCopy(local_68);
                    /* try { // try from 00408c46 to 00408c4a has its CatchHandler @ 00408e3d */
                reverseCopy(local_48);
                    /* try { // try from 00408c55 to 00408c6e has its CatchHandler @ 00408e2c */
                poVar4 = std::operator<<(poVar4,local_48);
                std::operator<<(poVar4,"\n");
                std::__cxx11::string::~string(local_48);
                std::__cxx11::string::~string(local_68);
                std::__cxx11::string::~string(local_88);
                std::__new_allocator<char>::~__new_allocator((__new_allocator<char> *)&local_b9);
                    /* try { // try from 00408cb7 to 00408cbb has its CatchHandler @ 00408eb2 */
                poVar4 = std::operator<<((ostream *)std::cout,"[decode] ");
                local_b0 = &local_b9;
                    /* try { // try from 00408ce7 to 00408ceb has its CatchHandler @ 00408e9d */
                std::__cxx11::string::string<>
                          (local_88,"[svc/01] Mirror first. Then hush.",&local_b9);
                rot13Copy(local_68,local_88);
                rot13Copy(local_48,local_68);
                    /* try { // try from 00408d1c to 00408d35 has its CatchHandler @ 00408e74 */
                poVar4 = std::operator<<(poVar4,local_48);
                std::operator<<(poVar4,"\n");
                std::__cxx11::string::~string(local_48);
                std::__cxx11::string::~string(local_68);
                std::__cxx11::string::~string(local_88);
                std::__new_allocator<char>::~__new_allocator((__new_allocator<char> *)&local_b9);
                if (DAT_005d90f1 == '\0') {
                  std::operator<<((ostream *)std::cout,
                                  "[decode] mirror relay not armed; deeper inspection unavailable.\n "
                                 );
                }
                else {
                    /* try { // try from 00408d89 to 00408e09 has its CatchHandler @ 00408eb2 */
                  std::operator<<((ostream *)std::cout,
                                  "[decode] inspection confirms reflected and rotated maintenance te xt paths.\n"
                                 );
                }
              }
              else {
                bVar2 = std::operator==(local_a8,"reset");
                if (bVar2) {
                  DAT_005d90f1 = '\0';
                  DAT_005d90f2 = 0;
                  std::operator<<((ostream *)std::cout,"[svc] maintenance-only flags dropped.\n");
                }
                else {
                  std::operator<<((ostream *)std::cout,"[svc] unknown command.\n");
                }
              }
            }
          }
        }
        bVar2 = true;
      }
    }
    else {
      bVar2 = false;
    }
    std::__cxx11::string::~string(local_a8);
  } while (bVar2);
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* enterOverrideToken() */

void enterOverrideToken(void)

{
  char cVar1;
  istream *piVar2;
  ostream *poVar3;
  long in_FS_OFFSET;
  string local_68 [32];
  string local_48 [40];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  std::operator<<((ostream *)std::cout,"override token> ");
  std::__cxx11::string::string(local_68);
                    /* try { // try from 0040973b to 00409772 has its CatchHandler @ 004097e0 */
  piVar2 = std::getline<>((istream *)&std::cin,local_68);
  cVar1 = std::ios::operator!((ios *)(piVar2 + *(long *)(*(long *)piVar2 + -0x18)));
  if (cVar1 == '\0') {
    validate(local_48);
                    /* try { // try from 00409784 to 0040979d has its CatchHandler @ 004097cf */
    poVar3 = std::operator<<((ostream *)std::cout,local_48);
    std::operator<<(poVar3,"\n");
    std::__cxx11::string::~string(local_48);
  }
  std::__cxx11::string::~string(local_68);
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* showStatus() */

void showStatus(void)

{
  ostream *poVar1;
  char *pcVar2;
  
  std::operator<<((ostream *)std::cout,"\n=== room status ===\n");
  poVar1 = std::operator<<((ostream *)std::cout,"hallway lights   : ");
  if (g_state == '\0') {
    pcVar2 = "OFF";
  }
  else {
    pcVar2 = "ON";
  }
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,"\n");
  poVar1 = std::operator<<((ostream *)std::cout,"vent route       : ");
  pcVar2 = (char *)ventName(DAT_005d90e4);
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,"\n");
  poVar1 = std::operator<<((ostream *)std::cout,"camera bus       : ");
  pcVar2 = (char *)cameraName(DAT_005d90e8);
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,"\n");
  poVar1 = std::operator<<((ostream *)std::cout,"door patch count : ");
  poVar1 = (ostream *)std::ostream::operator<<(poVar1,DAT_005d90ec);
  std::operator<<(poVar1,"\n");
  poVar1 = std::operator<<((ostream *)std::cout,"battery bridge   : ");
  if (DAT_005d90f0 == '\0') {
    pcVar2 = "OPEN";
  }
  else {
    pcVar2 = "ENGAGED";
  }
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,"\n");
  poVar1 = std::operator<<((ostream *)std::cout,"inspection mode  : ");
  if (DAT_005d90f1 == '\0') {
    pcVar2 = "DISABLED";
  }
  else {
    pcVar2 = "MIRROR READY";
  }
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,"\n");
  poVar1 = std::operator<<((ostream *)std::cout,"alarm speaker    : ");
  if (DAT_005d90f2 == '\0') {
    pcVar2 = "ACTIVE";
  }
  else {
    pcVar2 = "MUTED";
  }
  poVar1 = std::operator<<(poVar1,pcVar2);
  std::operator<<(poVar1,"\n");
  std::operator<<((ostream *)std::cout,"===================\n");
  return;
}


/* WARNING: Removing unreachable block (ram,0x00abf701) */
/* WARNING: Removing unreachable block (ram,0x00abf6c5) */
/* validate(std::__cxx11::string const&) */

void validate(string *param_1)

{
  long lVar1;
  long *plVar2;
  undefined8 in_RCX;
  ulong unaff_RBP;
  long lVar3;
  int iVar4;
  bool bVar5;
  
  do {
    iVar4 = 0x20;
    lVar3 = 0xa93c54;
    do {
      LOCK();
      bVar5 = *(int *)(lVar3 + 0xd3) == 0;
      if (bVar5) {
        *(int *)(lVar3 + 0xd3) = 1;
      }
      UNLOCK();
      if (bVar5) {
        *(undefined8 *)(lVar3 + 0xbb) = 0x400000;
        *(undefined8 *)(lVar3 + 0xf3) = 0x6bfe6524;
        *(ulong *)(lVar3 + 0xf3) = *(ulong *)(lVar3 + 0xf3) ^ 0x6b5b5524;
        if (lVar3 == 0xa93c54) {
          uRam0000000000a5f19c = 0x9300;
          uRam0000000000a93d3f = 0xa5f19c;
        }
        *(ulong *)(lVar3 + 0xc3) = unaff_RBP ^ 0x7fdff267;
        *(ulong *)(lVar3 + 0xc3) = *(ulong *)(lVar3 + 0xc3) ^ 0x7fdff267;
        *(undefined8 *)(lVar3 + 0xb2) = 0x6f505c06;
        *(ulong *)(lVar3 + 0xb2) = *(ulong *)(lVar3 + 0xb2) ^ 0x6ffd0bb4;
        lVar1 = lRam0000000000a93d2b;
        plVar2 = (long *)0xaa8ac0;
        goto LAB_00abfb21;
      }
      lVar3 = lVar3 + 0x180;
      iVar4 = iVar4 + -1;
    } while (iVar4 != 0);
  } while( true );
  while (lVar3 != 0xa93c54) {
LAB_00abfb21:
    if (lRam0000000000a93d2b == 0xaa8ac0) break;
  }
  if (lRam0000000000a93d2b != 0xaa8ac0) {
    for (iVar4 = 0x292; iVar4 != 0; iVar4 = iVar4 + -1) {
      *plVar2 = *plVar2 + 0x400000;
      plVar2 = plVar2 + 1;
    }
    lRam0000000000a93d2b = 0xaa8ac0;
  }
  if (*(long *)(lVar3 + 0xd7) != 0xaa8ac0) {
    *(undefined8 *)(lVar3 + 0xd7) = 0x76a88997;
    *(long *)(lVar3 + 0xd7) = *(long *)(lVar3 + 0xd7) + -0x75fdfed7;
  }
                    /* WARNING: Could not recover jumptable at 0x00abfd39. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam0000000000aa9318)(param_1,0xa93c54,lVar1,0x400000,in_RCX,0x9300);
  return;
}

