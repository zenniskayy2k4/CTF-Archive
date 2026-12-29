
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___0010ffe8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___0010ffe8)();
  }
  return iVar1;
}


// Function: FUN_00106020

void FUN_00106020(void)

{
  (*(code *)PTR_0010f8e0)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_0010ffd0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x00107ba3) */
/* WARNING: Removing unreachable block (ram,0x00107baf) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00107be4) */
/* WARNING: Removing unreachable block (ram,0x00107bf0) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_0010ffe0 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: cookiepolicy_get

undefined1 cookiepolicy_get(void)

{
  char cVar1;
  undefined1 uVar2;
  
  cVar1 = *(char *)(*(long *)(curconfig + 0x40) + (long)cookiepolicy);
  uVar2 = 2;
  if (cVar1 != '@') {
    uVar2 = cVar1 == 'a';
  }
  return uVar2;
}


// Function: insecurecontent

void insecurecontent(undefined8 param_1,undefined8 param_2,long param_3)

{
  *(undefined4 *)(param_3 + 0x6c) = 1;
  return;
}


// Function: die

void die(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
        undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
        undefined8 param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
        undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  long in_FS_OFFSET;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined1 *local_d0;
  undefined1 *local_c8;
  undefined8 local_c0;
  undefined1 local_b8 [8];
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_c0 = *(undefined8 *)(in_FS_OFFSET + 0x28);
  local_d8 = 8;
  local_d4 = 0x30;
  local_d0 = &stack0x00000008;
  local_c8 = local_b8;
  local_b0 = param_10;
  local_a8 = param_11;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  __vfprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,param_9,&local_d8);
                    /* WARNING: Subroutine does not return */
  exit(1);
}


// Function: usage

void usage(void)

{
                    /* WARNING: Subroutine does not return */
  die(
     "usage: surf [-bBdDfFgGiIkKmMnNsStTvwxX]\n[-a cookiepolicies ] [-c cookiefile] [-C stylefile] [-e xid]\n[-r scriptfile] [-u useragent] [-z zoomlevel] [uri]\n"
     );
}


// Function: reload

void reload(long param_1,int *param_2)

{
  if (*param_2 == 0) {
    webkit_web_view_reload(*(undefined8 *)(param_1 + 8));
  }
  else {
    webkit_web_view_reload_bypass_cache(*(undefined8 *)(param_1 + 8));
  }
  return;
}


// Function: sighup

void sighup(void)

{
  long lVar1;
  long in_FS_OFFSET;
  undefined8 local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = 0;
  for (lVar1 = clients; lVar1 != 0; lVar1 = *(long *)(lVar1 + 0x98)) {
    reload(lVar1,&local_28);
  }
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: sigchld

void sigchld(void)

{
  __pid_t _Var1;
  __sighandler_t p_Var2;
  
  p_Var2 = signal(0x11,sigchld);
  if (p_Var2 != (__sighandler_t)0xffffffffffffffff) {
    do {
      _Var1 = waitpid(-1,(int *)0x0,1);
    } while (0 < _Var1);
    return;
  }
                    /* WARNING: Subroutine does not return */
  die("Can\'t install SIGCHLD handler");
}


// Function: downloadstarted

void downloadstarted(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  g_signal_connect_data(param_2,"notify::response",responsereceived,param_3,0,0);
  return;
}


// Function: viewusrmsgrcv

undefined8 viewusrmsgrcv(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  char *__s1;
  undefined8 uVar2;
  
  __s1 = (char *)webkit_user_message_get_name(param_2);
  iVar1 = strcmp(__s1,"page-created");
  if (iVar1 == 0) {
    if (-1 < DAT_00112bf4) {
      uVar2 = g_unix_fd_list_new_from_array(&DAT_00112bf4,1);
      uVar2 = webkit_user_message_new_with_fd_list("surf-pipe",0,uVar2);
      webkit_user_message_send_reply(param_2,uVar2);
    }
  }
  else {
    __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"surf: Unknown UserMessage: %s\n",__s1);
  }
  return 1;
}


// Function: permissionrequested

undefined8 permissionrequested(undefined8 param_1,long *param_2)

{
  int iVar1;
  uint uVar2;
  long lVar3;
  undefined8 uVar4;
  
  lVar3 = webkit_geolocation_permission_request_get_type();
  if (param_2 == (long *)0x0) {
    webkit_user_media_permission_request_get_type();
    uVar4 = 0;
  }
  else {
    if (((long *)*param_2 == (long *)0x0) || (*(long *)*param_2 != lVar3)) {
      iVar1 = g_type_check_instance_is_a(param_2);
      if (iVar1 == 0) {
        lVar3 = webkit_user_media_permission_request_get_type();
        if ((((long *)*param_2 == (long *)0x0) || (*(long *)*param_2 != lVar3)) &&
           (uVar4 = g_type_check_instance_is_a(param_2), (int)uVar4 == 0)) {
          return uVar4;
        }
        iVar1 = webkit_user_media_permission_is_for_audio_device(param_2);
        uVar2 = 0;
        if (iVar1 == 0) {
          iVar1 = webkit_user_media_permission_is_for_video_device(param_2);
          uVar2 = (-(uint)(iVar1 == 0) & 0x1f) + 1;
        }
      }
      else {
        uVar2 = 0xc;
      }
    }
    else {
      uVar2 = 0xc;
    }
    if (*(int *)((ulong)uVar2 * 0x10 + curconfig) == 0) {
      webkit_permission_request_deny(param_2);
      uVar4 = 1;
    }
    else {
      webkit_permission_request_allow(param_2);
      uVar4 = 1;
    }
  }
  return uVar4;
}


// Function: buttonreleased

undefined4 buttonreleased(undefined8 param_1,long param_2,long param_3)

{
  uint uVar1;
  int iVar2;
  uint *puVar3;
  
  uVar1 = webkit_hit_test_result_get_context(*(undefined8 *)(param_3 + 0x30));
  puVar3 = &buttons;
  iVar2 = 0;
  while (((((uVar1 & *puVar3) == 0 || (*(uint *)(param_2 + 0x34) != puVar3[2])) ||
          (((*(uint *)(param_2 + 0x30) ^ puVar3[1]) & 5) != 0)) ||
         (*(code **)(puVar3 + 4) == (code *)0x0))) {
    iVar2 = iVar2 + 1;
    puVar3 = puVar3 + 10;
    if (iVar2 == 6) {
      return 0;
    }
  }
  (**(code **)(puVar3 + 4))
            (param_3,&DAT_001100f8 + (long)iVar2 * 0x28,*(undefined8 *)(param_3 + 0x30));
  return (&DAT_00110100)[(long)iVar2 * 10];
}


// Function: geturi

char * geturi(long param_1)

{
  char *pcVar1;
  
  pcVar1 = (char *)webkit_web_view_get_uri(*(undefined8 *)(param_1 + 8));
  if (pcVar1 == (char *)0x0) {
    pcVar1 = "about:blank";
  }
  return pcVar1;
}


// Function: setatom

void setatom(long param_1,int param_2,char *param_3)

{
  size_t sVar1;
  
  sVar1 = strlen(param_3);
  XChangeProperty(dpy,*(undefined8 *)(param_1 + 0x50),(&atoms)[param_2],DAT_00112cd8,8,0,param_3,
                  (int)sVar1 + 1);
  XSync(dpy,0);
  return;
}


// Function: evalscript

void evalscript(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
               undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
               long param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
               undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  undefined8 uVar1;
  long in_FS_OFFSET;
  undefined4 local_e8;
  undefined4 local_e4;
  undefined1 *local_e0;
  undefined1 *local_d8;
  long local_d0;
  undefined1 local_c8 [16];
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  
  if (in_AL != '\0') {
    local_98 = param_1;
    local_88 = param_2;
    local_78 = param_3;
    local_68 = param_4;
    local_58 = param_5;
    local_48 = param_6;
    local_38 = param_7;
    local_28 = param_8;
  }
  local_d0 = *(long *)(in_FS_OFFSET + 0x28);
  local_e8 = 0x10;
  local_e4 = 0x30;
  local_e0 = &stack0x00000008;
  local_d8 = local_c8;
  local_b8 = param_11;
  local_b0 = param_12;
  local_a8 = param_13;
  local_a0 = param_14;
  uVar1 = g_strdup_vprintf(param_10,&local_e8);
  webkit_web_view_evaluate_javascript
            (*(undefined8 *)(param_9 + 8),uVar1,0xffffffffffffffff,0,0,0,0,0);
  g_free(uVar1);
  if (local_d0 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: loadfailedtls

undefined8
loadfailedtls(undefined8 param_1,undefined8 param_2,undefined8 param_3,uint param_4,long param_5)

{
  long lVar1;
  long *plVar2;
  undefined8 uVar3;
  char *pcVar4;
  long in_FS_OFFSET;
  undefined8 local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  plVar2 = (long *)g_string_new(0);
  uVar3 = g_object_ref(param_3);
  *(undefined8 *)(param_5 + 0x40) = uVar3;
  *(uint *)(param_5 + 0x48) = param_4;
  *(undefined4 *)(param_5 + 0x70) = 1;
  if ((param_4 & 1) == 0) {
    if ((param_4 & 2) != 0) {
      if (plVar2 == (long *)0x0) {
LAB_00108310:
        g_string_append_len(0,
                            "The certificate does not match the expected identity of the site that it was retrieved from.<br>"
                            ,0x60);
        if ((param_4 & 4) != 0) goto LAB_00108330;
        if ((param_4 & 8) != 0) goto LAB_00108350;
      }
      else {
LAB_0010845d:
        if (plVar2[1] + 0x60U < (ulong)plVar2[2]) {
          pcVar4 = (char *)(plVar2[1] + *plVar2);
          if ((">" < pcVar4) ||
             (pcVar4 + 0x60 <
              "The certificate does not match the expected identity of the site that it was retrieved from.<br>"
             )) {
            builtin_strncpy(pcVar4,
                            "The certificate does not match the expected identity of the site that it was retrieved from.<br>"
                            ,0x60);
          }
          else {
            builtin_strncpy(pcVar4,
                            "The certificate does not match the expected identity of the site that it was retrieved from.<br>"
                            ,0x60);
          }
          lVar1 = plVar2[1];
          plVar2[1] = lVar1 + 0x60;
          *(undefined1 *)(*plVar2 + 0x60 + lVar1) = 0;
        }
        else {
          g_string_insert_len(plVar2,0xffffffffffffffff,
                              "The certificate does not match the expected identity of the site that it was retrieved from.<br>"
                              ,0x60);
        }
        if ((param_4 & 4) != 0) goto LAB_001089a6;
        if ((param_4 & 8) != 0) goto LAB_0010855e;
      }
      goto LAB_00108db0;
    }
    if ((param_4 & 4) == 0) goto LAB_001082db;
    if (plVar2 == (long *)0x0) {
LAB_00108330:
      g_string_append_len(0,"The certificate\'s activation time is still in the future.<br>",0x3d);
      if ((param_4 & 8) != 0) goto LAB_00108350;
      if ((param_4 & 0x10) == 0) goto LAB_00108a6f;
      goto LAB_00108370;
    }
LAB_001089a6:
    if (plVar2[1] + 0x3dU < (ulong)plVar2[2]) {
      pcVar4 = (char *)(plVar2[1] + *plVar2);
      if ((">" < pcVar4) ||
         (pcVar4 + 0x3d < "The certificate\'s activation time is still in the future.<br>")) {
        builtin_strncpy(pcVar4,"The certificate\'s activation time is still in the future.<br>",0x3d
                       );
      }
      else {
        builtin_strncpy(pcVar4,"The certificate\'s activation time is still in the future.<br>",0x3d
                       );
      }
      lVar1 = plVar2[1];
      plVar2[1] = lVar1 + 0x3d;
      *(undefined1 *)(*plVar2 + 0x3d + lVar1) = 0;
    }
    else {
      g_string_insert_len(plVar2,0xffffffffffffffff,
                          "The certificate\'s activation time is still in the future.<br>",0x3d);
    }
    if ((param_4 & 8) != 0) goto LAB_0010855e;
    if ((param_4 & 0x10) != 0) goto LAB_001085e5;
LAB_00108a6f:
    if ((param_4 & 0x20) != 0) {
      if (plVar2 == (long *)0x0) goto LAB_00108390;
LAB_001086e3:
      if (plVar2[1] + 0x37U < (ulong)plVar2[2]) {
        pcVar4 = (char *)(plVar2[1] + *plVar2);
        if ((">" < pcVar4) ||
           (pcVar4 + 0x37 < "The certificate\'s algorithm is considered insecure.<br>")) {
          builtin_strncpy(pcVar4,"The certificate\'s algorithm is considered insecure.<br>",0x37);
        }
        else {
          builtin_strncpy(pcVar4,"The certificate\'s algorithm is considered insecure.<br>",0x37);
        }
        lVar1 = plVar2[1];
        plVar2[1] = lVar1 + 0x37;
        *(undefined1 *)(*plVar2 + 0x37 + lVar1) = 0;
      }
      else {
        g_string_insert_len(plVar2,0xffffffffffffffff,
                            "The certificate\'s algorithm is considered insecure.<br>",0x37);
      }
joined_r0x00108d5f:
      if ((param_4 & 0x40) == 0) goto LAB_00108834;
LAB_00108794:
      if (plVar2[1] + 0x33U < (ulong)plVar2[2]) {
        pcVar4 = (char *)(plVar2[1] + *plVar2);
        if ((">" < pcVar4) ||
           (pcVar4 + 0x33 < "Some error occurred validating the certificate.<br>")) {
          builtin_strncpy(pcVar4,"Some error occurred validating the certificate.<br>",0x33);
        }
        else {
          builtin_strncpy(pcVar4,"Some error occurred validating the certificate.<br>",0x33);
        }
        lVar1 = plVar2[1];
        plVar2[1] = lVar1 + 0x33;
        *(undefined1 *)(*plVar2 + 0x33 + lVar1) = 0;
      }
      else {
        g_string_insert_len(plVar2,0xffffffffffffffff,
                            "Some error occurred validating the certificate.<br>",0x33);
      }
      goto LAB_00108834;
    }
LAB_00108d7f:
    if ((param_4 & 0x40) == 0) goto LAB_00108834;
    if (plVar2 != (long *)0x0) goto LAB_00108794;
  }
  else {
    if (plVar2 == (long *)0x0) {
      g_string_append_len(0,"The signing certificate authority is not known.<br>",0x33);
      if ((param_4 & 2) != 0) goto LAB_00108310;
      if ((param_4 & 4) != 0) goto LAB_00108330;
    }
    else {
      if (plVar2[1] + 0x33U < (ulong)plVar2[2]) {
        pcVar4 = (char *)(plVar2[1] + *plVar2);
        if ((">" < pcVar4) ||
           (pcVar4 + 0x33 < "The signing certificate authority is not known.<br>")) {
          builtin_strncpy(pcVar4,"The signing certificate authority is not known.<br>",0x33);
        }
        else {
          builtin_strncpy(pcVar4,"The signing certificate authority is not known.<br>",0x33);
        }
        lVar1 = plVar2[1];
        plVar2[1] = lVar1 + 0x33;
        *(undefined1 *)(*plVar2 + 0x33 + lVar1) = 0;
      }
      else {
        g_string_insert_len(plVar2,0xffffffffffffffff,
                            "The signing certificate authority is not known.<br>",0x33);
      }
      if ((param_4 & 2) != 0) goto LAB_0010845d;
      if ((param_4 & 4) != 0) goto LAB_001089a6;
    }
LAB_001082db:
    if ((param_4 & 8) == 0) {
LAB_00108db0:
      if ((param_4 & 0x10) == 0) goto LAB_00108a6f;
      if (plVar2 == (long *)0x0) goto LAB_00108370;
LAB_001085e5:
      if (plVar2[1] + 99U < (ulong)plVar2[2]) {
        pcVar4 = (char *)(plVar2[1] + *plVar2);
        if ((">" < pcVar4) ||
           (pcVar4 + 99 <
            "The certificate has been revoked according to the GTlsConnection\'s certificate revocation list.<br>"
           )) {
          builtin_strncpy(pcVar4,
                          "The certificate has been revoked according to the GTlsConnection\'s certificate revocation list.<br>"
                          ,99);
        }
        else {
          builtin_strncpy(pcVar4,
                          "The certificate has been revoked according to the GTlsConnection\'s certificate revocation list.<br>"
                          ,99);
        }
        lVar1 = plVar2[1];
        plVar2[1] = lVar1 + 99;
        *(undefined1 *)(*plVar2 + 99 + lVar1) = 0;
      }
      else {
        g_string_insert_len(plVar2,0xffffffffffffffff,
                            "The certificate has been revoked according to the GTlsConnection\'s certificate revocation list.<br>"
                            ,99);
      }
      if ((param_4 & 0x20) != 0) goto LAB_001086e3;
      goto joined_r0x00108d5f;
    }
    if (plVar2 != (long *)0x0) {
LAB_0010855e:
      if (plVar2[1] + 0x20U < (ulong)plVar2[2]) {
        pcVar4 = (char *)(plVar2[1] + *plVar2);
        if ((">" < pcVar4) || (pcVar4 + 0x20 < "The certificate has expired.<br>")) {
          builtin_strncpy(pcVar4,"The certificate has expired.<br>",0x20);
        }
        else {
          builtin_strncpy(pcVar4,"The certificate has expired.<br>",0x20);
        }
        lVar1 = plVar2[1];
        plVar2[1] = lVar1 + 0x20;
        *(undefined1 *)(*plVar2 + 0x20 + lVar1) = 0;
      }
      else {
        g_string_insert_len(plVar2,0xffffffffffffffff,"The certificate has expired.<br>",0x20);
      }
      if ((param_4 & 0x10) != 0) goto LAB_001085e5;
      if ((param_4 & 0x20) != 0) goto LAB_001086e3;
      goto LAB_00108d7f;
    }
LAB_00108350:
    g_string_append_len(0,"The certificate has expired.<br>",0x20);
    if ((param_4 & 0x10) == 0) {
      if ((param_4 & 0x20) == 0) goto LAB_00108d7f;
LAB_00108390:
      g_string_append_len(0,"The certificate\'s algorithm is considered insecure.<br>",0x37);
    }
    else {
LAB_00108370:
      g_string_append_len(0,
                          "The certificate has been revoked according to the GTlsConnection\'s certificate revocation list.<br>"
                          ,99);
      if ((param_4 & 0x20) != 0) goto LAB_00108390;
    }
    if ((param_4 & 0x40) == 0) goto LAB_00108834;
  }
  g_string_append_len(0,"Some error occurred validating the certificate.<br>",0x33);
LAB_00108834:
  g_object_get(param_3,"certificate-pem",&local_38,0);
  uVar3 = g_strdup_printf(&DAT_0010d2a8,param_2,*plVar2,local_38);
  g_free(local_38);
  g_string_free(plVar2,1);
  webkit_web_view_load_alternate_html(*(undefined8 *)(param_5 + 8),uVar3,param_2,0);
  g_free(uVar3);
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 1;
}


// Function: updatewinid

void updatewinid(long param_1)

{
  __snprintf_chk(winid,0x40,2,0x40,&DAT_0010d7be,*(undefined8 *)(param_1 + 0x50));
  return;
}


// Function: spawn

void spawn(undefined8 param_1,undefined8 *param_2)

{
  __pid_t _Var1;
  
  _Var1 = fork();
  if (_Var1 != 0) {
    return;
  }
  if (dpy != 0) {
    close(*(int *)(dpy + 0x10));
  }
  close(spair);
  close(DAT_00112bf4);
  setsid();
  execvp(*(char **)*param_2,(char **)*param_2);
  __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"%s: execvp %s",argv0,*(undefined8 *)*param_2);
  perror(" failed");
                    /* WARNING: Subroutine does not return */
  exit(1);
}


// Function: newwindow

void newwindow(undefined8 param_1,long *param_2,int param_3)

{
  int iVar1;
  int iVar2;
  undefined *puVar3;
  int iVar4;
  long in_FS_OFFSET;
  long *local_170;
  long local_168;
  undefined *local_160;
  undefined8 local_158;
  undefined *local_150;
  undefined *local_148 [2];
  long alStack_138 [24];
  undefined1 local_78 [72];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_170 = &local_168;
  local_168 = argv0;
  local_160 = &DAT_0010d81a;
  local_158 = *(undefined8 *)(curconfig + 0x40);
  local_150 = &DAT_0010d7db;
  if (*(int *)(curconfig + 0x160) != 0) {
    local_150 = &DAT_0010d7d8;
  }
  iVar4 = 4;
  if (cookiefile != (undefined *)0x0) {
    iVar1 = g_strcmp0(cookiefile,"");
    if (iVar1 != 0) {
      local_148[0] = &DAT_0010d81d;
      local_148[1] = cookiefile;
      iVar4 = 6;
    }
  }
  if (stylefile != 0) {
    iVar1 = g_strcmp0(stylefile,"");
    if (iVar1 != 0) {
      iVar1 = iVar4 + 1;
      (&local_168)[iVar4] = (long)&DAT_0010d820;
      iVar4 = iVar4 + 2;
      (&local_168)[iVar1] = stylefile;
    }
  }
  puVar3 = &DAT_0010d7e1;
  if (*(int *)(curconfig + 0x60) != 0) {
    puVar3 = &DAT_0010d7de;
  }
  iVar1 = iVar4 + 1;
  (&local_168)[iVar4] = (long)puVar3;
  if ((param_3 == 0) && (embed != 0)) {
    (&local_168)[iVar1] = (long)&DAT_0010d823;
    __snprintf_chk(local_78,0x40,2,0x40,&DAT_0010d7be);
    iVar1 = iVar4 + 3;
    (&local_168)[iVar4 + 2] = (long)local_78;
  }
  puVar3 = &DAT_0010d7e7;
  if (*(int *)(curconfig + 0x150) != 0) {
    puVar3 = &DAT_0010d7e4;
  }
  (&local_168)[iVar1] = (long)puVar3;
  puVar3 = &DAT_0010d7ed;
  if (*(int *)(curconfig + 0xc0) != 0) {
    puVar3 = &DAT_0010d7ea;
  }
  (&local_168)[iVar1 + 1] = (long)puVar3;
  puVar3 = &DAT_0010d7f3;
  if (*(int *)(curconfig + 0x110) != 0) {
    puVar3 = &DAT_0010d7f0;
  }
  (&local_168)[iVar1 + 2] = (long)puVar3;
  puVar3 = &DAT_0010d7f9;
  if (*(int *)(curconfig + 0x100) != 0) {
    puVar3 = &DAT_0010d7f6;
  }
  (&local_168)[iVar1 + 3] = (long)puVar3;
  puVar3 = &DAT_0010d7ff;
  if (*(int *)(curconfig + 0x1d0) != 0) {
    puVar3 = &DAT_0010d7fc;
  }
  (&local_168)[iVar1 + 4] = (long)puVar3;
  puVar3 = &DAT_0010d805;
  if (*(int *)(curconfig + 0xe0) != 0) {
    puVar3 = &DAT_0010d802;
  }
  iVar4 = iVar1 + 6;
  (&local_168)[iVar1 + 5] = (long)puVar3;
  if (scriptfile != (undefined *)0x0) {
    iVar2 = g_strcmp0(scriptfile,"");
    if (iVar2 != 0) {
      (&local_168)[iVar4] = (long)&DAT_0010d826;
      iVar4 = iVar1 + 8;
      (&local_168)[iVar1 + 7] = (long)scriptfile;
    }
  }
  puVar3 = &DAT_0010d80b;
  if (*(int *)(curconfig + 0xf0) != 0) {
    puVar3 = &DAT_0010d808;
  }
  (&local_168)[iVar4] = (long)puVar3;
  puVar3 = &DAT_0010d811;
  if (*(int *)(curconfig + 0x1c0) != 0) {
    puVar3 = &DAT_0010d80e;
  }
  iVar1 = iVar4 + 2;
  (&local_168)[iVar4 + 1] = (long)puVar3;
  if (fulluseragent != (undefined *)0x0) {
    iVar2 = g_strcmp0(fulluseragent,"");
    if (iVar2 != 0) {
      (&local_168)[iVar1] = (long)&DAT_0010d829;
      iVar1 = iVar4 + 4;
      (&local_168)[iVar4 + 3] = (long)fulluseragent;
    }
  }
  if (showxid != 0) {
    (&local_168)[iVar1] = (long)&DAT_0010d82c;
    iVar1 = iVar1 + 1;
  }
  puVar3 = &DAT_0010d817;
  if (*(int *)(curconfig + 0x30) != 0) {
    puVar3 = &DAT_0010d814;
  }
  (&local_168)[iVar1] = (long)puVar3;
  (&local_168)[iVar1 + 1] = (long)&DAT_0010d82f;
  iVar4 = iVar1 + 2;
  if (*param_2 != 0) {
    iVar4 = iVar1 + 3;
    (&local_168)[iVar1 + 2] = *param_2;
  }
  (&local_168)[iVar4] = 0;
  spawn(param_1,&local_170);
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: clicknewwindow

void clicknewwindow(undefined8 param_1,undefined4 *param_2,undefined8 param_3)

{
  long in_FS_OFFSET;
  undefined8 local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = webkit_hit_test_result_get_link_uri(param_3);
  newwindow(param_1,&local_28,*param_2);
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: clickexternplayer

void clickexternplayer(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  long in_FS_OFFSET;
  char **local_40;
  char *local_38;
  undefined *local_30;
  char *local_28;
  undefined8 local_20;
  undefined8 local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_38 = "/bin/sh";
  local_30 = &DAT_0010d81d;
  local_28 = "mpv --really-quiet \"$0\"";
  local_20 = webkit_hit_test_result_get_media_uri(param_3);
  local_18 = 0;
  local_40 = &local_38;
  spawn(param_1,&local_40);
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: download

void download(undefined8 param_1,undefined8 param_2)

{
  long in_FS_OFFSET;
  char **local_80;
  char *local_78;
  undefined *local_70;
  char *local_68;
  undefined *local_60;
  char *local_58;
  char *local_50;
  undefined8 local_48;
  undefined *local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined8 local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_78 = "st";
  local_70 = &DAT_0010d823;
  local_68 = "/bin/sh";
  local_60 = &DAT_0010d81d;
  local_58 = "curl -g -L -J -O -A \"$1\" -b \"$2\" -c \"$2\" -e \"$3\" \"$4\"; read";
  local_50 = "surf-download";
  local_48 = useragent;
  local_40 = cookiefile;
  local_38 = geturi();
  local_30 = webkit_uri_response_get_uri(param_2);
  local_28 = 0;
  local_80 = &local_78;
  spawn(param_1,&local_80);
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: decidepolicy

undefined8 decidepolicy(undefined8 param_1,undefined8 param_2,int param_3,undefined8 param_4)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  undefined8 uVar4;
  long lVar5;
  byte *__s;
  size_t sVar6;
  byte *pbVar7;
  long in_FS_OFFSET;
  char **local_60;
  char *local_58;
  undefined *local_50;
  char *local_48;
  byte *local_40;
  undefined8 local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_3 == 1) {
    uVar4 = webkit_navigation_policy_decision_get_navigation_action(param_2);
    uVar2 = webkit_navigation_action_get_navigation_type(uVar4);
    if (uVar2 < 5) {
      uVar4 = webkit_navigation_action_get_request(uVar4);
      local_60 = (char **)webkit_uri_request_get_uri(uVar4);
      newwindow(param_4,&local_60,0);
    }
    webkit_policy_decision_ignore(param_2);
    goto LAB_001094bf;
  }
  if (param_3 != 2) {
    if (param_3 == 0) {
      uVar4 = webkit_navigation_policy_decision_get_navigation_action(param_2);
      webkit_navigation_action_get_navigation_type(uVar4);
      lVar5 = webkit_navigation_action_get_frame_name(uVar4);
      if (lVar5 == 0) {
        webkit_policy_decision_use(param_2);
      }
      else {
        webkit_policy_decision_ignore(param_2);
      }
    }
    else {
      webkit_policy_decision_ignore(param_2);
    }
    goto LAB_001094bf;
  }
  uVar4 = webkit_response_policy_decision_get_response(param_2);
  __s = (byte *)webkit_uri_response_get_uri(uVar4);
  if (__s == (byte *)0x0) {
    iVar3 = g_str_has_suffix(0,"/favicon.ico");
    if (iVar3 == 0) {
      iVar3 = g_str_has_prefix(0,"http://");
      if (((((iVar3 == 0) && (iVar3 = g_str_has_prefix(0,"https://"), iVar3 == 0)) &&
           (iVar3 = g_str_has_prefix(0,"about:"), iVar3 == 0)) &&
          ((iVar3 = g_str_has_prefix(0,"file://"), iVar3 == 0 &&
           (iVar3 = g_str_has_prefix(0,"webkit://"), iVar3 == 0)))) &&
         ((iVar3 = g_str_has_prefix(0,"data:"), iVar3 == 0 &&
          (iVar3 = g_str_has_prefix(0,"blob:"), iVar3 == 0)))) {
        iVar3 = g_str_has_prefix(0,"webkit-pdfjs-viewer://");
        if (iVar3 != 0) goto LAB_001097ac;
        goto LAB_00109636;
      }
      goto LAB_00109777;
    }
  }
  else {
    sVar6 = strlen((char *)__s);
    if ((sVar6 < 0xc) || (iVar3 = memcmp(__s + (sVar6 - 0xc),"/favicon.ico",0xc), iVar3 != 0)) {
      if ((((((sVar6 < 7) || (iVar3 = memcmp(__s,"http://",7), iVar3 != 0)) &&
            ((sVar6 < 8 || (iVar3 = memcmp(__s,"https://",8), iVar3 != 0)))) &&
           ((sVar6 < 6 || (iVar3 = memcmp(__s,"about:",6), iVar3 != 0)))) &&
          ((sVar6 < 7 || (iVar3 = memcmp(__s,"file://",7), iVar3 != 0)))) &&
         (((sVar6 < 9 || (iVar3 = memcmp(__s,"webkit://",9), iVar3 != 0)) &&
          ((sVar6 < 5 ||
           ((iVar3 = memcmp(__s,"data:",5), iVar3 != 0 &&
            (iVar3 = memcmp(__s,"blob:",5), iVar3 != 0)))))))) {
        if ((0x15 < sVar6) && (iVar3 = memcmp(__s,"webkit-pdfjs-viewer://",0x16), iVar3 == 0)) {
LAB_001097ac:
          if (*(int *)(curconfig + 0x130) != 0) goto LAB_00109777;
        }
LAB_00109636:
        if (*__s != 0) {
          sVar6 = strlen((char *)__s);
          pbVar7 = __s;
          do {
            if (pbVar7 == __s + sVar6) {
              local_58 = "/bin/sh";
              local_50 = &DAT_0010d81d;
              local_48 = "xdg-open \"$0\"";
              local_38 = 0;
              local_60 = &local_58;
              local_40 = __s;
              spawn(param_4,&local_60);
              webkit_policy_decision_ignore(param_2);
              goto LAB_001094bf;
            }
            bVar1 = *pbVar7;
            pbVar7 = pbVar7 + 1;
          } while ((*(byte *)(*(long *)PTR_g_ascii_table_0010fff8 + (ulong)bVar1 * 2) & 0x40) != 0);
        }
      }
LAB_00109777:
      iVar3 = webkit_response_policy_decision_is_mime_type_supported(param_2);
      if (iVar3 == 0) {
        webkit_policy_decision_ignore(param_2);
        download(param_4,uVar4);
      }
      else {
        webkit_policy_decision_use(param_2);
      }
      goto LAB_001094bf;
    }
  }
  webkit_policy_decision_ignore(param_2);
LAB_001094bf:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 1;
}


// Function: closeview

void closeview(undefined8 param_1,undefined8 *param_2)

{
  gtk_widget_destroy(*param_2);
  return;
}


// Function: navigate

void navigate(long param_1,int *param_2)

{
  if (*param_2 < 0) {
    webkit_web_view_go_back(*(undefined8 *)(param_1 + 8));
  }
  else if (0 < *param_2) {
    webkit_web_view_go_forward(*(undefined8 *)(param_1 + 8));
  }
  return;
}


// Function: clicknavigate

void clicknavigate(void)

{
  navigate();
  return;
}


// Function: initwebextensions

void initwebextensions(undefined8 param_1)

{
  webkit_web_context_set_web_extensions_directory(param_1,"/usr/local/lib/surf");
  return;
}


// Function: responsereceived

void responsereceived(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = webkit_download_get_response();
  download(param_3,uVar1);
  webkit_download_cancel(param_1);
  return;
}


// Function: show_cookie_manager

void show_cookie_manager(long param_1)

{
  undefined8 uVar1;
  
  uVar1 = webkit_web_view_get_context(*(undefined8 *)(param_1 + 8));
  uVar1 = webkit_web_context_get_cookie_manager(uVar1);
  webkit_cookie_manager_get_all_cookies(uVar1,0,print_cookies_callback,param_1);
  return;
}


// Function: print_cookies_callback

void print_cookies_callback(undefined8 param_1,undefined8 param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  long in_FS_OFFSET;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_48 = 0;
  puVar2 = (undefined8 *)webkit_cookie_manager_get_all_cookies_finish(param_1,param_2,&local_48);
  if (local_48 == 0) {
    __printf_chk(2,"---- COOKIE MANAGER ----\n");
    __printf_chk(2,"[.midnightflag.fr] SECRET = %s\n",secret_b64);
    for (puVar1 = puVar2; puVar1 != (undefined8 *)0x0; puVar1 = (undefined8 *)puVar1[1]) {
      uVar5 = *puVar1;
      uVar3 = soup_cookie_get_value(uVar5);
      uVar4 = soup_cookie_get_name(uVar5);
      uVar5 = soup_cookie_get_domain(uVar5);
      __printf_chk(2,"[%s] %s = %s\n",uVar5,uVar4,uVar3);
    }
    __printf_chk(2,"-------------------------------\n");
    g_list_free_full(puVar2,PTR_soup_cookie_free_0010ffb0);
  }
  else {
    __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"Error getting cookies: %s\n",
                  *(undefined8 *)(local_48 + 8));
    g_error_free(local_48);
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: toggleinspector

void toggleinspector(long param_1)

{
  int iVar1;
  
  iVar1 = webkit_web_inspector_is_attached(*(undefined8 *)(param_1 + 0x20));
  if (iVar1 == 0) {
    if (*(int *)(curconfig + 0xe0) != 0) {
      webkit_web_inspector_show(*(undefined8 *)(param_1 + 0x20));
    }
  }
  else {
    webkit_web_inspector_close(*(undefined8 *)(param_1 + 0x20));
  }
  return;
}


// Function: showcert

void showcert(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  long in_FS_OFFSET;
  undefined8 *local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  lVar1 = *(long *)(param_1 + 0x40);
  if ((lVar1 != 0) || (lVar1 = *(long *)(param_1 + 0x38), lVar1 != 0)) {
    g_object_get(lVar1,"certificate",&local_28,0);
    uVar2 = gcr_simple_certificate_new(*local_28,*(undefined4 *)(local_28 + 1));
    g_byte_array_unref(local_28);
    uVar3 = gtk_window_new(0);
    uVar4 = gcr_certificate_widget_new(uVar2);
    g_object_unref(uVar2);
    gtk_container_add(uVar3,uVar4);
    gtk_widget_show_all(uVar3);
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: print

void print(undefined8 *param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = *param_1;
  uVar2 = webkit_print_operation_new(param_1[1]);
  webkit_print_operation_run_dialog(uVar2,uVar1);
  return;
}


// Function: clipboard

void clipboard(long param_1,int *param_2)

{
  undefined8 uVar1;
  long lVar2;
  
  if (*param_2 == 0) {
    lVar2 = *(long *)(param_1 + 0x88);
    if (lVar2 == 0) {
      lVar2 = geturi();
    }
    uVar1 = gtk_clipboard_get(1);
    gtk_clipboard_set_text(uVar1,lVar2,0xffffffff);
  }
  else {
    uVar1 = gtk_clipboard_get(1);
    gtk_clipboard_request_text(uVar1,pasteuri,param_1);
  }
  return;
}


// Function: zoom

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void zoom(long param_1,int *param_2)

{
  double dVar1;
  
  if (*param_2 < 1) {
    if (*param_2 < 0) {
      webkit_web_view_set_zoom_level
                ((double)*(float *)(curconfig + 0x1f0) - _DAT_0010e100,*(undefined8 *)(param_1 + 8))
      ;
    }
    else {
      webkit_web_view_set_zoom_level(DAT_0010e108,*(undefined8 *)(param_1 + 8));
    }
  }
  else {
    webkit_web_view_set_zoom_level
              ((double)*(float *)(curconfig + 0x1f0) + _DAT_0010e100,*(undefined8 *)(param_1 + 8));
  }
  dVar1 = (double)webkit_web_view_get_zoom_level(*(undefined8 *)(param_1 + 8));
  *(float *)(curconfig + 0x1f0) = (float)dVar1;
  return;
}


// Function: msgext

void msgext(long param_1,char param_2,char *param_3)

{
  ssize_t sVar1;
  
  if (-1 < spair) {
    __snprintf_chk(&msg_0,8,2,8,"%c%c%c",*(undefined1 *)(param_1 + 0x58),(int)param_2,(int)*param_3)
    ;
    sVar1 = send(spair,&msg_0,3,0);
    if (sVar1 != 3) {
      __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"surf: error sending: %hhu/%c/%d (%d)\n",
                    *(undefined1 *)(param_1 + 0x58),(int)param_2,*(undefined4 *)param_3,3);
    }
    return;
  }
  return;
}


// Function: scrollh

void scrollh(undefined8 param_1,undefined8 param_2)

{
  msgext(param_1,0x68,param_2);
  return;
}


// Function: scrollv

void scrollv(undefined8 param_1,undefined8 param_2)

{
  msgext(param_1,0x76,param_2);
  return;
}


// Function: stop

void stop(long param_1)

{
  webkit_web_view_stop_loading(*(undefined8 *)(param_1 + 8));
  return;
}


// Function: destroyclient

void destroyclient(void *param_1)

{
  void *pvVar1;
  void *pvVar2;
  
  webkit_web_view_stop_loading(*(undefined8 *)((long)param_1 + 8));
  pvVar1 = clients;
  do {
    pvVar2 = pvVar1;
    if (pvVar2 == (void *)0x0) {
      clients = *(void **)((long)param_1 + 0x98);
      goto LAB_00109d9b;
    }
    pvVar1 = *(void **)((long)pvVar2 + 0x98);
  } while (*(void **)((long)pvVar2 + 0x98) != param_1);
  *(undefined8 *)((long)pvVar2 + 0x98) = *(undefined8 *)((long)param_1 + 0x98);
LAB_00109d9b:
  free(param_1);
  return;
}


// Function: destroywin

void destroywin(undefined8 param_1,undefined8 param_2)

{
  destroyclient(param_2);
  if (clients == 0) {
    gtk_main_quit();
  }
  return;
}


// Function: togglefullscreen

void togglefullscreen(undefined8 *param_1)

{
  if (*(int *)((long)param_1 + 100) == 0) {
    gtk_window_fullscreen(*param_1);
  }
  else {
    gtk_window_unfullscreen(*param_1);
  }
  return;
}


// Function: showview

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void showview(undefined8 param_1,undefined8 *param_2)

{
  undefined8 uVar1;
  undefined8 uVar2;
  long in_FS_OFFSET;
  undefined1 local_58 [16];
  undefined1 local_48 [16];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_58 = (undefined1  [16])0x0;
  local_48 = (undefined1  [16])0x0;
  uVar1 = webkit_web_view_get_find_controller(param_2[1]);
  param_2[5] = uVar1;
  uVar1 = webkit_web_view_get_inspector(param_2[1]);
  param_2[4] = uVar1;
  uVar1 = webkit_web_view_get_page_id(param_2[1]);
  param_2[0xb] = uVar1;
  if (embed == 0) {
    uVar1 = gtk_window_new(0);
    uVar2 = g_path_get_basename(argv0);
    gtk_window_set_wmclass(uVar1,uVar2,&DAT_0010d932);
    g_free(uVar2);
    uVar2 = g_strdup_printf("%s[%lu]",&DAT_0010d932,param_2[0xb]);
    gtk_window_set_role(uVar1,uVar2);
    g_free(uVar2);
    gtk_window_set_default_size(uVar1,800,600);
  }
  else {
    uVar1 = gtk_plug_new();
  }
  g_signal_connect_data(uVar1,"destroy",destroywin,param_2,0,0);
  g_signal_connect_data(uVar1,"enter-notify-event",winevent,param_2,0,0);
  g_signal_connect_data(uVar1,"key-press-event",winevent,param_2,0,0);
  g_signal_connect_data(uVar1,"leave-notify-event",winevent,param_2,0,0);
  g_signal_connect_data(uVar1,"window-state-event",winevent,param_2,0,0);
  *param_2 = uVar1;
  gtk_container_add(uVar1,param_2[1]);
  gtk_widget_show_all(*param_2);
  gtk_widget_grab_focus(param_2[1]);
  uVar1 = gtk_widget_get_window(*param_2);
  uVar2 = gdk_x11_window_get_xid(uVar1);
  param_2[10] = uVar2;
  updatewinid(param_2);
  if (showxid != 0) {
    uVar2 = gtk_widget_get_display(*param_2);
    gdk_display_sync(uVar2);
    puts(winid);
    fflush(*(FILE **)PTR_stdout_0010ffb8);
  }
  if (*(int *)(curconfig + 0xd0) != 0) {
    webkit_web_view_set_background_color(param_2[1],local_58);
  }
  if (*(int *)(curconfig + 0x100) == 0) {
    gdk_window_set_events(uVar1,0x3fffffe);
    gdk_window_add_filter(uVar1,processx,param_2);
  }
  if (*(int *)(curconfig + 0x150) != 0) {
    togglefullscreen(param_2,0);
  }
  if (*(float *)(curconfig + 0x1f0) != _DAT_0010d004) {
    webkit_web_view_set_zoom_level((double)*(float *)(curconfig + 0x1f0),param_2[1]);
  }
  setatom(param_2,0,"");
  setatom(param_2,2,"about:blank");
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: updatetitle

void updatetitle(undefined8 *param_1)

{
  long lVar1;
  int iVar2;
  undefined8 uVar3;
  char *pcVar4;
  
  lVar1 = curconfig;
  pcVar4 = (char *)param_1[0x10];
  if ((pcVar4 == (char *)0x0) && (pcVar4 = (char *)param_1[0xf], pcVar4 == (char *)0x0)) {
    pcVar4 = "";
  }
  if (*(int *)(curconfig + 0x170) == 0) {
    gtk_window_set_title(*param_1,pcVar4);
  }
  else {
    iVar2 = cookiepolicy_get();
    togglestats[0] = 'a';
    if (iVar2 != 1) {
      togglestats[0] = (iVar2 != 2) + '@';
    }
    togglestats[1] = (-(*(int *)(lVar1 + 0x20) == 0) & 0x20U) + 0x43;
    togglestats[2] = (-(*(int *)(lVar1 + 0xc0) == 0) & 0x20U) + 0x47;
    togglestats[3] = (-(*(int *)(lVar1 + 0x60) == 0) & 0x20U) + 0x44;
    togglestats[4] = (-(*(int *)(lVar1 + 0x110) == 0) & 0x20U) + 0x49;
    togglestats[5] = (-(*(int *)(lVar1 + 0xf0) == 0) & 0x20U) + 0x53;
    togglestats[6] = (-(*(int *)(lVar1 + 0x1d0) == 0) & 0x20U) + 0x4d;
    togglestats[8] = (-(*(int *)(lVar1 + 0x30) == 0) & 0x20U) + 0x58;
    togglestats[9] = (-(*(int *)(lVar1 + 0x1c0) == 0) & 0x20U) + 0x54;
    pagestats._0_1_ = '-';
    if ((*(int *)(param_1 + 0xd) != 0) && (pagestats._0_1_ = 'U', *(int *)(param_1 + 9) == 0)) {
      pagestats._0_1_ = 'U' - (*(int *)((long)param_1 + 0x6c) == 0);
    }
    pagestats._1_1_ = 0;
    if (*(int *)(param_1 + 0xc) == 100) {
      uVar3 = g_strdup_printf("%s:%s | %s",togglestats,&pagestats,pcVar4);
    }
    else {
      uVar3 = g_strdup_printf("[%i%%] %s:%s | %s",*(int *)(param_1 + 0xc),togglestats,&pagestats,
                              pcVar4);
    }
    gtk_window_set_title(*param_1,uVar3);
    g_free(uVar3);
  }
  return;
}


// Function: mousetargetchanged

void mousetargetchanged(undefined8 param_1,undefined8 param_2,undefined8 param_3,long param_4)

{
  byte bVar1;
  undefined8 uVar2;
  
  bVar1 = webkit_hit_test_result_get_context(param_2);
  *(undefined8 *)(param_4 + 0x30) = param_2;
  if ((bVar1 & 4) == 0) {
    if ((bVar1 & 8) == 0) {
      uVar2 = 0;
      if ((bVar1 & 0x10) != 0) {
        uVar2 = webkit_hit_test_result_get_media_uri(param_2);
      }
    }
    else {
      uVar2 = webkit_hit_test_result_get_image_uri(param_2);
    }
  }
  else {
    uVar2 = webkit_hit_test_result_get_link_uri(param_2);
  }
  *(undefined8 *)(param_4 + 0x88) = uVar2;
  *(undefined8 *)(param_4 + 0x80) = uVar2;
  updatetitle(param_4);
  return;
}


// Function: titlechanged

void titlechanged(undefined8 param_1,undefined8 param_2,long param_3)

{
  undefined8 uVar1;
  
  uVar1 = webkit_web_view_get_title(*(undefined8 *)(param_3 + 8));
  *(undefined8 *)(param_3 + 0x78) = uVar1;
  updatetitle(param_3);
  return;
}


// Function: progresschanged

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void progresschanged(undefined8 param_1,undefined8 param_2,long param_3)

{
  double dVar1;
  
  dVar1 = (double)webkit_web_view_get_estimated_load_progress(*(undefined8 *)(param_3 + 8));
  *(int *)(param_3 + 0x60) = (int)(dVar1 * _DAT_0010e110);
  updatetitle(param_3);
  return;
}


// Function: setparameter

void setparameter(long param_1,int param_2,uint param_3,float *param_4)

{
  float fVar1;
  undefined *puVar2;
  undefined4 uVar3;
  int iVar4;
  long lVar5;
  undefined8 uVar6;
  char *pcVar7;
  undefined8 uVar8;
  char *pcVar9;
  long in_FS_OFFSET;
  undefined8 local_60;
  undefined1 local_58 [16];
  undefined1 local_48 [16];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_58 = (undefined1  [16])0x0;
  local_48 = (undefined1  [16])0x0;
  *(undefined4 *)(modparams + (ulong)param_3 * 4) =
       *(undefined4 *)((ulong)param_3 * 0x10 + curconfig + 8);
  switch(param_3) {
  case 2:
    webkit_settings_set_enable_caret_browsing(*(undefined8 *)(param_1 + 0x10),*param_4);
    goto switchD_0010a3de_caseD_c;
  case 3:
    if ((((*param_4 != 0.0) && (pcVar9 = (char *)geturi(), certs != (undefined *)0x0)) &&
        (iVar4 = regexec((regex_t *)&DAT_00110650,pcVar9,0,(regmatch_t *)0x0,0),
        puVar2 = PTR_s_suckless_org_crt_00110648, iVar4 == 0)) &&
       (PTR_s_suckless_org_crt_00110648 != (undefined *)0x0)) {
      lVar5 = g_tls_certificate_new_from_file(PTR_s_suckless_org_crt_00110648,0);
      if (lVar5 == 0) {
        __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"Could not read certificate file: %s\n",
                      puVar2);
      }
      else {
        pcVar9 = strstr(pcVar9,"https://");
        if (pcVar9 != (char *)0x0) {
          pcVar9 = pcVar9 + 8;
          pcVar7 = strchr(pcVar9,0x2f);
          uVar6 = g_strndup(pcVar9,(long)pcVar7 - (long)pcVar9);
          webkit_web_context_allow_tls_certificate_for_host
                    (*(undefined8 *)(param_1 + 0x18),lVar5,uVar6);
          g_free(uVar6);
        }
        g_object_unref(lVar5);
      }
    }
    break;
  case 4:
    uVar3 = cookiepolicy_get();
    uVar6 = webkit_web_context_get_cookie_manager(*(undefined8 *)(param_1 + 0x18));
    webkit_cookie_manager_set_accept_policy(uVar6,uVar3);
    goto switchD_0010a3de_caseD_c;
  case 5:
    fVar1 = *param_4;
    uVar6 = gtk_settings_get_default();
    g_object_set(uVar6,"gtk-application-prefer-dark-theme",fVar1,0);
    break;
  case 6:
    webkit_web_context_set_cache_model(*(undefined8 *)(param_1 + 0x18),*param_4 != 0.0);
    break;
  case 7:
    webkit_settings_set_default_charset(*(undefined8 *)(param_1 + 0x10),*(undefined8 *)param_4);
    break;
  case 8:
    webkit_settings_set_enable_dns_prefetching(*(undefined8 *)(param_1 + 0x10),*param_4);
    break;
  case 10:
    webkit_settings_set_allow_file_access_from_file_urls(*(undefined8 *)(param_1 + 0x10),*param_4);
    webkit_settings_set_allow_universal_access_from_file_urls
              (*(undefined8 *)(param_1 + 0x10),*param_4);
    break;
  case 0xb:
    webkit_settings_set_default_font_size(*(undefined8 *)(param_1 + 0x10),*param_4);
    break;
  case 0xc:
    goto switchD_0010a3de_caseD_c;
  case 0xd:
    if (*param_4 != 0.0) {
      webkit_web_view_set_background_color(*(undefined8 *)(param_1 + 8),local_58);
    }
    break;
  case 0xe:
    webkit_settings_set_enable_developer_extras(*(undefined8 *)(param_1 + 0x10),*param_4);
    break;
  case 0xf:
    webkit_settings_set_enable_javascript(*(undefined8 *)(param_1 + 0x10),*param_4);
    goto switchD_0010a3de_caseD_17;
  case 0x11:
    webkit_settings_set_auto_load_images(*(undefined8 *)(param_1 + 0x10),*param_4);
    goto switchD_0010a3de_caseD_17;
  case 0x12:
    webkit_settings_set_media_playback_requires_user_gesture
              (*(undefined8 *)(param_1 + 0x10),*param_4);
  case 0x17:
    goto switchD_0010a3de_caseD_17;
  case 0x18:
    webkit_settings_set_enable_site_specific_quirks(*(undefined8 *)(param_1 + 0x10),*param_4);
    goto switchD_0010a3de_caseD_17;
  case 0x19:
    webkit_settings_set_enable_smooth_scrolling(*(undefined8 *)(param_1 + 0x10),*param_4);
    break;
  case 0x1a:
    webkit_web_context_set_spell_checking_enabled(*(undefined8 *)(param_1 + 0x18),*param_4);
    break;
  case 0x1c:
    fVar1 = *param_4;
    uVar6 = webkit_web_view_get_website_data_manager(*(undefined8 *)(param_1 + 8));
    webkit_website_data_manager_set_tls_errors_policy(uVar6,fVar1 != 0.0);
    goto switchD_0010a3de_caseD_17;
  case 0x1d:
    uVar6 = webkit_web_view_get_user_content_manager(*(undefined8 *)(param_1 + 8));
    webkit_user_content_manager_remove_all_style_sheets(uVar6);
    if (*param_4 != 0.0) {
      pcVar7 = (char *)geturi(param_1);
      pcVar9 = stylefile;
      if ((stylefile == (char *)0x0) &&
         ((styles == (undefined *)0x0 ||
          (iVar4 = regexec((regex_t *)&DAT_001106b0,pcVar7,0,(regmatch_t *)0x0,0),
          pcVar9 = PTR_s_default_css_001106a8, iVar4 != 0)))) {
        pcVar9 = "";
      }
      iVar4 = g_file_get_contents(pcVar9,&local_60,0,0);
      if (iVar4 == 0) {
        __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"Could not read style file: %s\n",pcVar9)
        ;
      }
      else {
        uVar6 = webkit_user_style_sheet_new(local_60,0,0,0,0);
        uVar8 = webkit_web_view_get_user_content_manager(*(undefined8 *)(param_1 + 8));
        webkit_user_content_manager_add_style_sheet(uVar8,uVar6);
        g_free(local_60);
      }
    }
switchD_0010a3de_caseD_c:
    updatetitle(param_1);
    break;
  case 0x1e:
    webkit_settings_set_enable_webgl(*(undefined8 *)(param_1 + 0x10),*param_4);
switchD_0010a3de_caseD_17:
    updatetitle(param_1);
    if (param_2 != 0) {
      reload(param_1,param_4);
    }
    break;
  case 0x1f:
    webkit_web_view_set_zoom_level((double)*param_4,*(undefined8 *)(param_1 + 8));
  }
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: newclient

void * newclient(long param_1)

{
  int iVar1;
  undefined4 uVar2;
  void *pvVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  
  pvVar3 = calloc(1,0xa0);
  if (pvVar3 != (void *)0x0) {
    *(void **)((long)pvVar3 + 0x98) = clients;
    clients = pvVar3;
    *(undefined4 *)((long)pvVar3 + 0x60) = 100;
    if ((param_1 == 0) || (*(long *)(param_1 + 8) == 0)) {
      uVar6 = webkit_settings_new_with_settings
                        ("allow-file-access-from-file-urls",*(undefined4 *)(curconfig + 0xa0),
                         "allow-universal-access-from-file-urls",*(undefined4 *)(curconfig + 0xa0),
                         "auto-load-images",*(undefined4 *)(curconfig + 0x110),"default-charset",
                         *(undefined8 *)(curconfig + 0x70),"default-font-size",
                         *(undefined4 *)(curconfig + 0xb0),"enable-caret-browsing",
                         *(undefined4 *)(curconfig + 0x20),"enable-developer-extras",
                         *(undefined4 *)(curconfig + 0xe0),"enable-dns-prefetching",
                         *(undefined4 *)(curconfig + 0x80),"enable-html5-database",
                         *(undefined4 *)(curconfig + 0x60),"enable-html5-local-storage",
                         *(undefined4 *)(curconfig + 0x60),"enable-javascript",
                         *(undefined4 *)(curconfig + 0xf0),"enable-site-specific-quirks",
                         *(undefined4 *)(curconfig + 0x180),"enable-smooth-scrolling",
                         *(undefined4 *)(curconfig + 400),"enable-webgl",
                         *(undefined4 *)(curconfig + 0x1e0),"media-playback-requires-user-gesture",
                         *(undefined4 *)(curconfig + 0x120),0);
      if (*fulluseragent == '\0') {
        webkit_settings_set_user_agent_with_application_details(uVar6,&DAT_0010d932,&DAT_0010daae);
      }
      else {
        webkit_settings_set_user_agent(uVar6);
      }
      useragent = webkit_settings_get_user_agent(uVar6);
      uVar4 = webkit_user_content_manager_new();
      if (*(int *)(curconfig + 0x90) == 0) {
        uVar5 = webkit_website_data_manager_new
                          ("base-cache-directory",cachedir,"base-data-directory",cachedir,0);
        uVar5 = webkit_web_context_new_with_website_data_manager(uVar5);
      }
      else {
        uVar5 = webkit_web_context_new_ephemeral();
      }
      uVar7 = webkit_web_context_get_cookie_manager(uVar5);
      iVar1 = *(int *)(curconfig + 0x1c0);
      uVar8 = webkit_web_context_get_website_data_manager(uVar5);
      webkit_website_data_manager_set_tls_errors_policy(uVar8,iVar1 != 0);
      webkit_web_context_set_cache_model(uVar5,*(int *)(curconfig + 0x60) != 0);
      if (*(int *)(curconfig + 0x90) == 0) {
        webkit_cookie_manager_set_persistent_storage(uVar7,cookiefile,0);
      }
      uVar2 = cookiepolicy_get();
      webkit_cookie_manager_set_accept_policy(uVar7,uVar2);
      webkit_web_context_set_preferred_languages(uVar5,*(undefined8 *)(curconfig + 0x140));
      webkit_web_context_set_spell_checking_languages(uVar5,*(undefined8 *)(curconfig + 0x1b0));
      webkit_web_context_set_spell_checking_enabled(uVar5,*(undefined4 *)(curconfig + 0x1a0));
      g_signal_connect_data(uVar5,"download-started",downloadstarted,pvVar3,0,0);
      g_signal_connect_data(uVar5,"initialize-web-extensions",initwebextensions,pvVar3,0,0);
      uVar7 = webkit_web_view_get_type();
      uVar4 = g_object_new(uVar7,"settings",uVar6,"user-content-manager",uVar4,"web-context",uVar5,0
                          );
    }
    else {
      uVar4 = webkit_web_view_new_with_related_view();
      uVar5 = webkit_web_view_get_context(uVar4);
      uVar6 = webkit_web_view_get_settings(uVar4);
    }
    g_signal_connect_data(uVar4,"notify::estimated-load-progress",progresschanged,pvVar3,0,0);
    g_signal_connect_data(uVar4,"notify::title",titlechanged,pvVar3,0,0);
    g_signal_connect_data(uVar4,"button-release-event",buttonreleased,pvVar3,0,0);
    g_signal_connect_data(uVar4,"close",closeview,pvVar3,0,0);
    g_signal_connect_data(uVar4,"create",createview,pvVar3,0,0);
    g_signal_connect_data(uVar4,"decide-policy",decidepolicy,pvVar3,0,0);
    g_signal_connect_data(uVar4,"insecure-content-detected",insecurecontent,pvVar3,0,0);
    g_signal_connect_data(uVar4,"load-failed-with-tls-errors",loadfailedtls,pvVar3,0,0);
    g_signal_connect_data(uVar4,"load-changed",loadchanged,pvVar3,0,0);
    g_signal_connect_data(uVar4,"mouse-target-changed",mousetargetchanged,pvVar3,0,0);
    g_signal_connect_data(uVar4,"permission-request",permissionrequested,pvVar3,0,0);
    g_signal_connect_data(uVar4,"ready-to-show",showview,pvVar3,0,0);
    g_signal_connect_data(uVar4,"user-message-received",viewusrmsgrcv,pvVar3,0,0);
    g_signal_connect_data(uVar4,"web-process-terminated",webprocessterminated,pvVar3,0,0);
    *(undefined8 *)((long)pvVar3 + 0x18) = uVar5;
    *(undefined8 *)((long)pvVar3 + 0x10) = uVar6;
    setparameter(pvVar3,0,5,curconfig + 0x50);
    *(undefined8 *)((long)pvVar3 + 8) = uVar4;
    return pvVar3;
  }
                    /* WARNING: Subroutine does not return */
  die("Cannot malloc!\n");
}


// Function: createview

undefined8 createview(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  uint uVar1;
  int iVar2;
  long lVar3;
  
  uVar1 = webkit_navigation_action_get_navigation_type(param_2);
  if (4 < uVar1) {
    if (uVar1 != 5) {
      return 0;
    }
    iVar2 = webkit_navigation_action_is_user_gesture(param_2);
    if (iVar2 != 0) {
      return 0;
    }
  }
  lVar3 = newclient(param_3);
  return *(undefined8 *)(lVar3 + 8);
}


// Function: seturiparameters

void seturiparameters(undefined8 param_1,char *param_2,uint *param_3)

{
  uint uVar1;
  int iVar2;
  
  if (uriparams != (undefined *)0x0) {
    iVar2 = regexec((regex_t *)&DAT_00110908,param_2,0,(regmatch_t *)0x0,0);
    curconfig = &DAT_00110708;
    if (iVar2 == 0) goto LAB_0010add7;
  }
  curconfig = defconfig;
LAB_0010add7:
  uVar1 = *param_3;
  do {
    if (uVar1 == 0x20) {
      return;
    }
    param_3 = param_3 + 1;
    if (uVar1 < 5) {
      if (2 < uVar1) goto LAB_0010ae00;
LAB_0010ae32:
      if ((*(int *)(defconfig + (long)(int)uVar1 * 0x10 + 8) <
           *(int *)(curconfig + (long)(int)uVar1 * 0x10 + 8)) ||
         (*(int *)(defconfig + (long)(int)uVar1 * 0x10 + 8) <
          *(int *)(modparams + (long)(int)uVar1 * 4))) goto LAB_0010ae00;
    }
    else {
      if (uVar1 != 0x1d) goto LAB_0010ae32;
LAB_0010ae00:
      setparameter(param_1,0,uVar1,curconfig + (long)(int)uVar1 * 0x10);
    }
    uVar1 = *param_3;
  } while( true );
}


// Function: toggle

void toggle(undefined8 param_1,int *param_2)

{
  uint *puVar1;
  long lVar2;
  
  lVar2 = curconfig;
  puVar1 = (uint *)(curconfig + (long)*param_2 * 0x10);
  *puVar1 = *puVar1 ^ 1;
  setparameter(param_1,1,*param_2,lVar2 + (long)*param_2 * 0x10);
  return;
}


// Function: togglecookiepolicy

void togglecookiepolicy(undefined8 param_1)

{
  size_t sVar1;
  
  sVar1 = strlen(*(char **)(curconfig + 0x40));
  cookiepolicy = (int)((ulong)(long)(cookiepolicy + 1) % sVar1);
  setparameter(param_1,0,4,0);
  return;
}


// Function: loadchanged

void loadchanged(undefined8 param_1,uint param_2,long param_3)

{
  long lVar1;
  int iVar2;
  undefined4 uVar3;
  undefined8 uVar4;
  long in_FS_OFFSET;
  undefined8 local_30;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar4 = geturi(param_3);
  if (param_2 == 2) {
    setatom(param_3,2,uVar4);
    *(undefined8 *)(param_3 + 0x78) = uVar4;
    seturiparameters(param_3,uVar4,loadcommitted);
    uVar3 = webkit_web_view_get_tls_info(*(undefined8 *)(param_3 + 8),param_3 + 0x38,param_3 + 0x48)
    ;
    *(undefined4 *)(param_3 + 0x68) = uVar3;
  }
  else if (param_2 < 3) {
    if (param_2 == 0) {
      setatom(param_3,2,uVar4);
      *(undefined8 *)(param_3 + 0x78) = uVar4;
      *(undefined4 *)(param_3 + 0x6c) = 0;
      *(undefined4 *)(param_3 + 0x68) = 0;
      seturiparameters(param_3,uVar4,loadtransient);
      if (*(int *)(param_3 + 0x70) == 0) {
        lVar1 = *(long *)(param_3 + 0x40);
        *(undefined8 *)(param_3 + 0x40) = 0;
        if (lVar1 != 0) {
          g_object_unref();
        }
      }
      else {
        *(undefined4 *)(param_3 + 0x70) = 0;
      }
    }
    else {
      setatom(param_3,2,uVar4);
      *(undefined8 *)(param_3 + 0x78) = uVar4;
      seturiparameters(param_3,uVar4,loadtransient);
    }
  }
  else if (param_2 == 3) {
    seturiparameters(param_3,uVar4,&loadfinished);
    iVar2 = g_file_get_contents(scriptfile,&local_30,&local_28,0);
    if ((iVar2 != 0) && (local_28 != 0)) {
      evalscript(param_3,"%s",local_30);
    }
    g_free(local_30);
  }
  updatetitle(param_3);
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: winevent

undefined8 winevent(undefined8 param_1,int *param_2,long param_3)

{
  uint uVar1;
  uint *puVar2;
  int iVar3;
  
  iVar3 = *param_2;
  if (iVar3 != 0xb) {
    if (0xb < iVar3) {
      if (iVar3 != 0x20) {
        return 0;
      }
      if (param_2[5] != 0x10) {
        return 0;
      }
      *(uint *)(param_3 + 100) = param_2[6] & 0x10;
      return 0;
    }
    if (iVar3 != 8) {
      if (iVar3 == 10) {
        *(undefined8 *)(param_3 + 0x80) = *(undefined8 *)(param_3 + 0x88);
        updatetitle(param_3);
        return 0;
      }
      return 0;
    }
    if (*(int *)(curconfig + 0x100) == 0) {
      uVar1 = gdk_keyval_to_lower(param_2[7]);
      puVar2 = &keys;
      iVar3 = 0;
      do {
        if (((uVar1 == puVar2[1]) && ((param_2[6] & 5U) == *puVar2)) && (*(long *)(puVar2 + 2) != 0)
           ) {
          updatewinid(param_3);
          (*(code *)(&PTR_spawn_001101e8)[(long)iVar3 * 3])
                    (param_3,&PTR___compound_literal_2_001101f0 + (long)iVar3 * 3);
          return 1;
        }
        iVar3 = iVar3 + 1;
        puVar2 = puVar2 + 6;
      } while (iVar3 != 0x26);
    }
  }
  *(undefined8 *)(param_3 + 0x80) = 0;
  updatetitle(param_3);
  return 0;
}


// Function: getatom

undefined1 * getatom(long param_1,int param_2)

{
  char *pcVar1;
  long in_FS_OFFSET;
  undefined1 local_3c [4];
  undefined1 local_38 [8];
  undefined1 local_30 [8];
  char *local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = (char *)0x0;
  XSync(dpy,0);
  XGetWindowProperty(dpy,*(undefined8 *)(param_1 + 0x50),(&atoms)[param_2],0,0x2000,0,DAT_00112cd8,
                     local_38,local_3c,local_30,local_30,&local_28);
  pcVar1 = local_28;
  if (local_28 == (char *)0x0) {
    buf_1[0] = 0;
  }
  else {
    strncpy(buf_1,local_28,0x1fff);
  }
  XFree(pcVar1);
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return buf_1;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: find

void find(long param_1,int *param_2)

{
  int iVar1;
  char *pcVar2;
  undefined8 uVar3;
  
  if ((param_2 == (int *)0x0) || (*param_2 == 0)) {
    pcVar2 = (char *)getatom(param_1,0);
    uVar3 = webkit_find_controller_get_search_text(*(undefined8 *)(param_1 + 0x28));
    iVar1 = g_strcmp0(uVar3,pcVar2);
    if (iVar1 == 0) {
      webkit_find_controller_search(*(undefined8 *)(param_1 + 0x28),"",0x11,0xffffffff);
    }
    webkit_find_controller_search(*(undefined8 *)(param_1 + 0x28),pcVar2,0x11,0xffffffff);
    if (*pcVar2 == '\0') {
      webkit_find_controller_search_finish(*(undefined8 *)(param_1 + 0x28));
    }
  }
  else if (*param_2 < 1) {
    webkit_find_controller_search_previous(*(undefined8 *)(param_1 + 0x28));
  }
  else {
    webkit_find_controller_search_next(*(undefined8 *)(param_1 + 0x28));
  }
  return;
}


// Function: webprocessterminated

void webprocessterminated(undefined8 param_1,int param_2,undefined8 *param_3)

{
  char *pcVar1;
  
  pcVar1 = "no memory";
  if (param_2 == 0) {
    pcVar1 = "crashed";
  }
  __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"web process terminated: %s\n",pcVar1);
  gtk_widget_destroy(*param_3);
  return;
}


// Function: untildepath

void untildepath(char *param_1)

{
  __uid_t __uid;
  char *pcVar1;
  char *__name;
  passwd *ppVar2;
  char *pcVar3;
  
  if ((param_1[1] == '/') || (param_1[1] == '\0')) {
    pcVar1 = param_1 + 1;
    pcVar3 = getenv("HOME");
    if (pcVar3 == (char *)0x0) {
      pcVar3 = getenv("USER");
      if (pcVar3 == (char *)0x0) {
        __uid = getuid();
        ppVar2 = getpwuid(__uid);
        if (ppVar2 == (passwd *)0x0) {
                    /* WARNING: Subroutine does not return */
          die("Can\'t get current user home directory\n");
        }
        pcVar3 = ppVar2->pw_dir;
      }
      else {
        ppVar2 = getpwnam(pcVar3);
        if (ppVar2 == (passwd *)0x0) {
                    /* WARNING: Subroutine does not return */
          die("Can\'t get user %s login information.\n",pcVar3);
        }
        pcVar3 = ppVar2->pw_dir;
      }
    }
  }
  else {
    pcVar1 = strchr(param_1,0x2f);
    if (pcVar1 == (char *)0x0) {
      __name = (char *)g_strdup(param_1 + 1);
    }
    else {
      __name = (char *)g_strndup(param_1 + 1,(long)pcVar1 - (long)(param_1 + 1));
    }
    ppVar2 = getpwnam(__name);
    if (ppVar2 == (passwd *)0x0) {
                    /* WARNING: Subroutine does not return */
      die("Can\'t get user %s login information.\n",__name);
    }
    pcVar3 = ppVar2->pw_dir;
    g_free(__name);
  }
  g_build_filename(pcVar3,pcVar1,0);
  return;
}


// Function: buildpath

char * buildpath(char *param_1)

{
  int iVar1;
  char *__name;
  char *pcVar2;
  
  if (*param_1 == '~') {
    __name = (char *)untildepath();
  }
  else {
    __name = (char *)g_strdup();
  }
  iVar1 = g_mkdir_with_parents(__name,0x1c0);
  if (-1 < iVar1) {
    pcVar2 = realpath(__name,(char *)0x0);
    g_free(__name);
    return pcVar2;
  }
                    /* WARNING: Subroutine does not return */
  die("Could not access directory: %s\n",__name);
}


// Function: buildfile

char * buildfile(undefined8 param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  char *__filename;
  FILE *__stream;
  
  uVar1 = g_path_get_dirname();
  uVar2 = g_path_get_basename(param_1);
  uVar3 = buildpath(uVar1);
  g_free(uVar1);
  __filename = (char *)g_build_filename(uVar3,uVar2,0);
  g_free(uVar3);
  g_free(uVar2);
  __stream = fopen(__filename,"a");
  if (__stream != (FILE *)0x0) {
    chmod(__filename,0x180);
    fclose(__stream);
    return __filename;
  }
                    /* WARNING: Subroutine does not return */
  die("Could not open file: %s\n",__filename);
}


// Function: loaduri

void loaduri(long param_1,undefined8 *param_2)

{
  int iVar1;
  size_t sVar2;
  char *__ptr;
  char *__s1;
  char *pcVar3;
  char *__file;
  long in_FS_OFFSET;
  stat sStack_d8;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  pcVar3 = (char *)*param_2;
  iVar1 = g_strcmp0(pcVar3,"");
  if (iVar1 == 0) goto LAB_0010b741;
  if (pcVar3 == (char *)0x0) {
    iVar1 = g_str_has_prefix(0,"http://");
    if ((((iVar1 != 0) || (iVar1 = g_str_has_prefix(0,"https://"), iVar1 != 0)) ||
        (iVar1 = g_str_has_prefix(0,"file://"), iVar1 != 0)) ||
       ((iVar1 = g_str_has_prefix(0,"webkit://"), iVar1 != 0 ||
        (iVar1 = g_str_has_prefix(0,"about:"), iVar1 != 0)))) goto LAB_0010b6f8;
LAB_0010b610:
    __file = pcVar3;
    if (*pcVar3 == '~') {
      __file = (char *)untildepath(pcVar3);
    }
    iVar1 = stat(__file,&sStack_d8);
    if ((iVar1 == 0) && (__ptr = realpath(__file,(char *)0x0), __ptr != (char *)0x0)) {
      __s1 = (char *)g_strdup_printf("file://%s",__ptr);
      free(__ptr);
    }
    else {
      __s1 = (char *)g_strdup_printf("https://%s",pcVar3);
    }
    if (__file != pcVar3) {
      free(__file);
    }
  }
  else {
    sVar2 = strlen(pcVar3);
    if ((((sVar2 < 7) ||
         ((iVar1 = memcmp(pcVar3,"http://",7), iVar1 != 0 &&
          ((sVar2 < 8 || (iVar1 = memcmp(pcVar3,"https://",8), iVar1 != 0)))))) &&
        ((sVar2 < 7 || (iVar1 = memcmp(pcVar3,"file://",7), iVar1 != 0)))) &&
       (((sVar2 < 9 || (iVar1 = memcmp(pcVar3,"webkit://",9), iVar1 != 0)) &&
        ((sVar2 < 6 || (iVar1 = memcmp(pcVar3,"about:",6), iVar1 != 0)))))) goto LAB_0010b610;
LAB_0010b6f8:
    __s1 = (char *)g_strdup(pcVar3);
  }
  setatom(param_1,2,__s1);
  pcVar3 = (char *)geturi(param_1);
  iVar1 = strcmp(__s1,pcVar3);
  if (iVar1 == 0) {
    reload(param_1,param_2);
  }
  else {
    webkit_web_view_load_uri(*(undefined8 *)(param_1 + 8),__s1);
    updatetitle(param_1);
  }
  g_free(__s1);
LAB_0010b741:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: processx

undefined8 processx(int *param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  long in_FS_OFFSET;
  undefined8 local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = 0;
  if ((*param_1 == 0x1c) && (param_1[0xe] == 0)) {
    if (*(long *)(param_1 + 10) == atoms) {
      find(param_3,0);
      uVar1 = 2;
    }
    else {
      uVar1 = 0;
      if (*(long *)(param_1 + 10) == DAT_00112cc8) {
        local_18 = getatom(param_3,1);
        loaduri(param_3,&local_18);
        uVar1 = 2;
      }
    }
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar1;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: pasteuri

void pasteuri(undefined8 param_1,long param_2,undefined8 param_3)

{
  long in_FS_OFFSET;
  long local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_18 = param_2;
  if (param_2 != 0) {
    loaduri(param_3,&local_18);
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: base64_encode

undefined1 * base64_encode(long param_1,ulong param_2)

{
  undefined1 auVar1 [16];
  uint uVar2;
  undefined1 *puVar3;
  ulong uVar4;
  int iVar5;
  int iVar6;
  ulong uVar7;
  undefined1 *puVar8;
  uint uVar9;
  ulong uVar10;
  long lVar11;
  
  uVar7 = (param_2 + 2) / 3;
  lVar11 = uVar7 * 4;
  puVar3 = malloc(lVar11 + 1);
  if (puVar3 != (undefined1 *)0x0) {
    if (param_2 != 0) {
      uVar4 = 0;
      puVar8 = puVar3;
      iVar5 = 0;
      do {
        iVar6 = iVar5 + 1;
        uVar10 = (ulong)iVar6;
        if (uVar10 < param_2) {
          iVar6 = iVar5 + 2;
          uVar2 = (uint)*(byte *)(param_1 + uVar10);
          uVar10 = (ulong)iVar6;
          if (uVar10 < param_2) {
            iVar6 = iVar5 + 3;
            uVar9 = (uint)*(byte *)(param_1 + uVar10);
          }
          else {
            uVar9 = 0;
          }
        }
        else {
          uVar2 = 0;
          uVar9 = 0;
        }
        uVar2 = (uint)*(byte *)(param_1 + uVar4) * 0x10000 + uVar9 + uVar2 * 0x100;
        *puVar8 = encoding_table[uVar2 >> 0x12];
        puVar8[1] = encoding_table[uVar2 >> 0xc & 0x3f];
        puVar8[2] = encoding_table[uVar2 >> 6 & 0x3f];
        puVar8[3] = encoding_table[uVar2 & 0x3f];
        uVar4 = (ulong)iVar6;
        puVar8 = puVar8 + 4;
        iVar5 = iVar6;
      } while (uVar4 < param_2);
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_2;
      iVar5 = *(int *)(mod_table +
                      (param_2 -
                      ((SUB168(auVar1 * ZEXT816(0xaaaaaaaaaaaaaaab),8) & 0xfffffffffffffffe) +
                      param_2 / 3)) * 4);
      if (0 < iVar5) {
        lVar11 = lVar11 + -1;
        puVar8 = puVar3 + lVar11;
        do {
          *puVar8 = 0x3d;
          puVar8 = puVar8 + -1;
        } while (puVar8 != puVar3 + (lVar11 - iVar5));
      }
    }
    puVar3[uVar7 * 4] = 0;
  }
  return puVar3;
}


// Function: little_encryption

undefined1 little_encryption(char param_1)

{
  return sbox[((int)param_1 & 0x1ffU) * 0x29c80 >> 5 & 0xfc];
}


// Function: b64encode

void b64encode(void)

{
  long lVar1;
  long lVar2;
  long in_FS_OFFSET;
  undefined4 local_c8 [46];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_c8[0] = 0x22;
  local_c8[1] = 0x91;
  local_c8[2] = 0x70;
  local_c8[3] = 0x6a;
  local_c8[4] = 100;
  local_c8[5] = 0x43;
  local_c8[6] = 0x5f;
  local_c8[7] = 0xfa;
  local_c8[8] = 0xbf;
  local_c8[9] = 0x50;
  local_c8[10] = 0xde;
  local_c8[0xb] = 0x53;
  local_c8[0xc] = 0x18;
  local_c8[0xd] = 0xde;
  local_c8[0xe] = 4;
  local_c8[0xf] = 0xbf;
  local_c8[0x10] = 0x50;
  local_c8[0x11] = 0xde;
  local_c8[0x12] = 0x65;
  local_c8[0x13] = 0xc4;
  local_c8[0x14] = 0x86;
  local_c8[0x15] = 0x50;
  local_c8[0x16] = 0xde;
  local_c8[0x17] = 0xba;
  local_c8[0x18] = 0x43;
  local_c8[0x19] = 0x61;
  local_c8[0x1a] = 0x61;
  local_c8[0x1b] = 0x50;
  local_c8[0x1c] = 0xde;
  local_c8[0x1d] = 0xfa;
  local_c8[0x1e] = 0x86;
  local_c8[0x1f] = 0x41;
  local_c8[0x20] = 0xde;
  local_c8[0x21] = 0x52;
  local_c8[0x22] = 0x5f;
  local_c8[0x23] = 0x52;
  local_c8[0x24] = 0x86;
  local_c8[0x25] = 0x18;
  local_c8[0x26] = 0x71;
  local_c8[0x27] = 0xe0;
  local_c8[0x28] = 0x86;
  local_c8[0x29] = 0x18;
  local_c8[0x2a] = 0x9c;
  local_c8[0x2b] = 0x20;
  lVar1 = g_malloc(0x2c);
  lVar2 = 0;
  do {
    *(char *)(lVar1 + lVar2) = (char)local_c8[lVar2];
    lVar2 = lVar2 + 1;
  } while (lVar2 != 0x2c);
  if (secret_b64 != 0) {
    g_free();
  }
  secret_b64 = g_base64_encode(lVar1,0x2c);
  g_free(lVar1);
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: computeFlag

void computeFlag(void)

{
  char cVar1;
  size_t sVar2;
  void *__ptr;
  ulong uVar3;
  long in_FS_OFFSET;
  char local_128 [32];
  char local_108 [128];
  char local_88 [104];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_108[0] = '\"';
  local_108[1] = '\0';
  local_108[2] = '\0';
  local_108[3] = '\0';
  local_108[4] = -0x6f;
  local_108[5] = '\0';
  local_108[6] = '\0';
  local_108[7] = '\0';
  local_108[8] = 'p';
  local_108[9] = '\0';
  local_108[10] = '\0';
  local_108[0xb] = '\0';
  local_108[0xc] = 'j';
  local_108[0xd] = '\0';
  local_108[0xe] = '\0';
  local_108[0xf] = '\0';
  local_108[0x10] = 'd';
  local_108[0x11] = '\0';
  local_108[0x12] = '\0';
  local_108[0x13] = '\0';
  local_108[0x14] = -0x6f;
  local_108[0x15] = '\0';
  local_108[0x16] = '\0';
  local_108[0x17] = '\0';
  local_108[0x18] = -0x46;
  local_108[0x19] = '\0';
  local_108[0x1a] = '\0';
  local_108[0x1b] = '\0';
  local_108[0x1c] = '\x18';
  local_108[0x1d] = '\0';
  local_108[0x1e] = '\0';
  local_108[0x1f] = '\0';
  local_108[0x20] = 'q';
  local_108[0x21] = '\0';
  local_108[0x22] = '\0';
  local_108[0x23] = '\0';
  local_108[0x24] = 'J';
  local_108[0x25] = '\0';
  local_108[0x26] = '\0';
  local_108[0x27] = '\0';
  local_108[0x28] = -0x73;
  local_108[0x29] = '\0';
  local_108[0x2a] = '\0';
  local_108[0x2b] = '\0';
  local_108[0x2c] = -0x22;
  local_108[0x2d] = '\0';
  local_108[0x2e] = '\0';
  local_108[0x2f] = '\0';
  local_108[0x30] = 'S';
  local_108[0x31] = '\0';
  local_108[0x32] = '\0';
  local_108[0x33] = '\0';
  local_108[0x34] = '\x04';
  local_108[0x35] = '\0';
  local_108[0x36] = '\0';
  local_108[0x37] = '\0';
  local_108[0x38] = -0x46;
  local_108[0x39] = '\0';
  local_108[0x3a] = '\0';
  local_108[0x3b] = '\0';
  local_108[0x3c] = -0x49;
  local_108[0x3d] = '\0';
  local_108[0x3e] = '\0';
  local_108[0x3f] = '\0';
  local_108[0x40] = 'C';
  local_108[0x41] = '\0';
  local_108[0x42] = '\0';
  local_108[0x43] = '\0';
  local_108[0x44] = -0x22;
  local_108[0x45] = '\0';
  local_108[0x46] = '\0';
  local_108[0x47] = '\0';
  local_108[0x48] = 'p';
  local_108[0x49] = '\0';
  local_108[0x4a] = '\0';
  local_108[0x4b] = '\0';
  local_108[0x4c] = '\x18';
  local_108[0x4d] = '\0';
  local_108[0x4e] = '\0';
  local_108[0x4f] = '\0';
  local_108[0x50] = 'p';
  local_108[0x51] = '\0';
  local_108[0x52] = '\0';
  local_108[0x53] = '\0';
  local_108[0x54] = 'S';
  local_108[0x55] = '\0';
  local_108[0x56] = '\0';
  local_108[0x57] = '\0';
  local_108[0x58] = -0x7a;
  local_108[0x59] = '\0';
  local_108[0x5a] = '\0';
  local_108[0x5b] = '\0';
  local_108[0x5c] = -0x22;
  local_108[0x5d] = '\0';
  local_108[0x5e] = '\0';
  local_108[0x5f] = '\0';
  local_108[0x60] = -0x18;
  local_108[0x61] = '\0';
  local_108[0x62] = '\0';
  local_108[99] = '\0';
  local_108[100] = 'P';
  local_108[0x65] = '\0';
  local_108[0x66] = '\0';
  local_108[0x67] = '\0';
  local_108[0x68] = 'A';
  local_108[0x69] = '\0';
  local_108[0x6a] = '\0';
  local_108[0x6b] = '\0';
  local_108[0x6c] = -0x41;
  local_108[0x6d] = '\0';
  local_108[0x6e] = '\0';
  local_108[0x6f] = '\0';
  local_108[0x70] = -100;
  local_108[0x71] = '\0';
  local_108[0x72] = '\0';
  local_108[0x73] = '\0';
  local_108[0x74] = 'C';
  local_108[0x75] = '\0';
  local_108[0x76] = '\0';
  local_108[0x77] = '\0';
  local_108[0x78] = ' ';
  local_108[0x79] = '\0';
  local_108[0x7a] = '\0';
  local_108[0x7b] = '\0';
  __printf_chk(2,"What\'s your hidden secret ?\n[>] ");
  fgets(local_88,100,*(FILE **)PTR_stdin_0010fff0);
  sVar2 = strcspn(local_88,"\n");
  local_88[sVar2] = '\0';
  uVar3 = 0;
  while( true ) {
    sVar2 = strlen(local_108);
    if (sVar2 <= uVar3) break;
    cVar1 = little_encryption((int)local_108[uVar3 * 4]);
    local_128[uVar3] = local_128[uVar3] + cVar1;
    uVar3 = uVar3 + 1;
  }
  sVar2 = strlen(local_128);
  __ptr = (void *)base64_encode(local_128,sVar2);
  __printf_chk(2,"Your ciphered input is : %s\n",__ptr);
  free(__ptr);
  __printf_chk(2,"Goodluck !\n");
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: main

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 main(int param_1,long *param_2)

{
  char cVar1;
  long lVar2;
  int iVar3;
  uint uVar4;
  __sighandler_t p_Var5;
  undefined8 uVar6;
  undefined *puVar7;
  int *piVar8;
  char *pcVar9;
  int *piVar10;
  char *pcVar11;
  long in_FS_OFFSET;
  char *local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = (char *)0x0;
  argv0 = *param_2;
  pcVar11 = (char *)param_2[1];
  while( true ) {
    iVar3 = param_1 + -1;
    param_2 = param_2 + 1;
    if (((pcVar11 == (char *)0x0) || (*pcVar11 != '-')) || (pcVar11[1] == '\0')) goto LAB_0010befd;
    if ((pcVar11[1] == '-') && (pcVar11[2] == '\0')) break;
    pcVar9 = pcVar11 + 1;
    *param_2 = (long)pcVar9;
    cVar1 = pcVar11[1];
    while (cVar1 != '\0') {
      switch(cVar1) {
      case 'B':
        defconfig._352_4_ = 1;
        defconfig._360_4_ = 2;
        break;
      case 'C':
        if (pcVar9[1] == '\0') {
          pcVar9 = (char *)param_2[1];
          if (pcVar9 != (char *)0x0) {
            iVar3 = param_1 + -2;
            param_2 = param_2 + 1;
            stylefile = pcVar9;
            goto LAB_0010c15e;
          }
          usage();
        }
        stylefile = pcVar9 + 1;
        goto LAB_0010c15e;
      case 'D':
        defconfig._96_4_ = 1;
        defconfig._104_4_ = 2;
        break;
      default:
        usage();
        goto LAB_0010c163;
      case 'F':
        defconfig._336_4_ = 1;
        defconfig._344_4_ = 2;
        break;
      case 'G':
        defconfig._192_4_ = 1;
        defconfig._200_4_ = 2;
        break;
      case 'I':
        defconfig._272_4_ = 1;
        defconfig._280_4_ = 2;
        break;
      case 'K':
        defconfig._256_4_ = 1;
        defconfig._264_4_ = 2;
        break;
      case 'M':
        defconfig._464_4_ = 1;
        defconfig._472_4_ = 2;
        break;
      case 'N':
        defconfig._224_4_ = 1;
        defconfig._232_4_ = 2;
        break;
      case 'S':
        defconfig._240_4_ = 1;
        defconfig._248_4_ = 2;
        break;
      case 'T':
        defconfig._448_4_ = 1;
        defconfig._456_4_ = 2;
        break;
      case 'X':
        defconfig._48_4_ = 1;
        defconfig._56_4_ = 2;
        break;
      case 'a':
        if (pcVar9[1] == '\0') {
          pcVar9 = (char *)param_2[1];
          if (pcVar9 == (char *)0x0) {
            usage();
            goto LAB_0010c146;
          }
          iVar3 = param_1 + -2;
          param_2 = param_2 + 1;
        }
        else {
LAB_0010c146:
          pcVar9 = pcVar9 + 1;
        }
        defconfig._72_4_ = 2;
        defconfig._64_8_ = pcVar9;
        goto LAB_0010c15e;
      case 'b':
        defconfig._352_4_ = 0;
        defconfig._360_4_ = 2;
        break;
      case 'c':
        if (pcVar9[1] == '\0') {
          pcVar9 = (char *)param_2[1];
          if (pcVar9 != (char *)0x0) {
            iVar3 = param_1 + -2;
            param_2 = param_2 + 1;
            cookiefile = pcVar9;
            goto LAB_0010c15e;
          }
          usage();
        }
        cookiefile = pcVar9 + 1;
        goto LAB_0010c15e;
      case 'd':
        defconfig._96_4_ = 0;
        defconfig._104_4_ = 2;
        break;
      case 'e':
        if (pcVar9[1] == '\0') {
          pcVar11 = (char *)param_2[1];
          if (pcVar11 == (char *)0x0) {
            usage();
            goto LAB_0010c2c2;
          }
          iVar3 = param_1 + -2;
          param_2 = param_2 + 1;
        }
        else {
LAB_0010c2c2:
          pcVar11 = pcVar9 + 1;
        }
        embed = strtol(pcVar11,(char **)0x0,0);
        goto LAB_0010c15e;
      case 'f':
        defconfig._336_4_ = 0;
        defconfig._344_4_ = 2;
        break;
      case 'g':
        defconfig._192_4_ = 0;
        defconfig._200_4_ = 2;
        break;
      case 'i':
        defconfig._272_4_ = 0;
        defconfig._280_4_ = 2;
        break;
      case 'k':
        defconfig._256_4_ = 0;
        defconfig._264_4_ = 2;
        break;
      case 'm':
        defconfig._464_4_ = 0;
        defconfig._472_4_ = 2;
        break;
      case 'n':
        defconfig._224_4_ = 0;
        defconfig._232_4_ = 2;
        break;
      case 'r':
        if (pcVar9[1] == '\0') {
          pcVar9 = (char *)param_2[1];
          if (pcVar9 != (char *)0x0) {
            iVar3 = param_1 + -2;
            param_2 = param_2 + 1;
            scriptfile = pcVar9;
            goto LAB_0010c15e;
          }
          usage();
        }
        scriptfile = pcVar9 + 1;
        goto LAB_0010c15e;
      case 's':
        defconfig._240_4_ = 0;
        defconfig._248_4_ = 2;
        break;
      case 't':
        defconfig._448_4_ = 0;
        defconfig._456_4_ = 2;
        break;
      case 'u':
        if (pcVar9[1] == '\0') {
          pcVar9 = (char *)param_2[1];
          if (pcVar9 != (char *)0x0) {
            iVar3 = param_1 + -2;
            param_2 = param_2 + 1;
            fulluseragent = pcVar9;
            goto LAB_0010c15e;
          }
          usage();
        }
        fulluseragent = pcVar9 + 1;
        goto LAB_0010c15e;
      case 'v':
                    /* WARNING: Subroutine does not return */
        die(&DAT_0010d590);
      case 'w':
        showxid = 1;
        break;
      case 'x':
        defconfig._48_4_ = 0;
        defconfig._56_4_ = 2;
        break;
      case 'z':
        if (pcVar9[1] == '\0') {
          pcVar11 = (char *)param_2[1];
          if (pcVar11 == (char *)0x0) {
            usage();
            goto LAB_0010c543;
          }
          iVar3 = param_1 + -2;
          param_2 = param_2 + 1;
        }
        else {
LAB_0010c543:
          pcVar11 = pcVar9 + 1;
        }
        defconfig._496_4_ = strtof(pcVar11,(char **)0x0);
        defconfig._504_4_ = 2;
LAB_0010c15e:
        *param_2 = *param_2 + 1;
        goto LAB_0010c163;
      }
      lVar2 = *param_2;
      pcVar9 = (char *)(lVar2 + 1);
      *param_2 = (long)pcVar9;
      cVar1 = *(char *)(lVar2 + 1);
    }
LAB_0010c163:
    pcVar11 = (char *)param_2[1];
    param_1 = iVar3;
  }
  param_2 = param_2 + 1;
  iVar3 = param_1 + -2;
LAB_0010befd:
  local_28 = "about:blank";
  if (0 < iVar3) {
    local_28 = (char *)*param_2;
  }
  computeFlag();
  b64encode();
  sigchld(0);
  p_Var5 = signal(1,sighup);
  if (p_Var5 == (__sighandler_t)0xffffffffffffffff) {
                    /* WARNING: Subroutine does not return */
    die("Can\'t install SIGHUP handler");
  }
  dpy = XOpenDisplay(0);
  if (dpy == 0) {
                    /* WARNING: Subroutine does not return */
    die("Can\'t open default display");
  }
  atoms = XInternAtom(dpy,"_SURF_FIND",0);
  DAT_00112cc8 = XInternAtom(dpy,"_SURF_GO",0);
  _DAT_00112cd0 = XInternAtom(dpy,"_SURF_URI",0);
  DAT_00112cd8 = XInternAtom(dpy,"UTF8_STRING",0);
  gtk_init(0,0);
  uVar6 = gdk_display_get_default();
  curconfig = defconfig;
  cookiefile = (undefined *)buildfile(cookiefile);
  scriptfile = (undefined *)buildfile(scriptfile);
  certdir = (undefined *)buildpath(certdir);
  puVar7 = (undefined *)0x0;
  if (*(int *)(curconfig + 0x90) == 0) {
    puVar7 = (undefined *)buildpath(cachedir);
  }
  cachedir = puVar7;
  uVar6 = gdk_display_get_default_seat(uVar6);
  gdk_seat_get_keyboard(uVar6);
  iVar3 = socketpair(1,2,0,&spair);
  if (iVar3 < 0) {
    fwrite("Unable to create sockets\n",1,0x19,*(FILE **)PTR_stderr_0010ffc0);
    DAT_00112bf4 = -1;
    spair = -1;
  }
  else {
    uVar6 = g_io_channel_unix_new(spair);
    g_io_channel_set_encoding(uVar6,0,0);
    uVar4 = g_io_channel_get_flags(uVar6);
    g_io_channel_set_flags(uVar6,uVar4 | 2,0);
    g_io_channel_set_close_on_unref(uVar6,1);
  }
  iVar3 = regcomp((regex_t *)&DAT_00110650,certs,1);
  if (iVar3 == 0) {
    PTR_s_suckless_org_crt_00110648 =
         (undefined *)g_strconcat(certdir,"/",PTR_s_suckless_org_crt_00110648,0);
  }
  else {
    __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"Could not compile regex: %s\n",certs);
    certs = (undefined *)0x0;
  }
  if (stylefile == (char *)0x0) {
    styledir = (undefined *)buildpath(styledir);
    iVar3 = regcomp((regex_t *)&DAT_001106b0,styles,1);
    if (iVar3 == 0) {
      PTR_s_default_css_001106a8 =
           (undefined *)g_strconcat(styledir,"/",PTR_s_default_css_001106a8,0);
    }
    else {
      __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"Could not compile regex: %s\n",styles);
      styles = (undefined *)0x0;
    }
    g_free(styledir);
  }
  else {
    stylefile = (char *)buildfile();
  }
  iVar3 = regcomp((regex_t *)&DAT_00110908,uriparams,1);
  if (iVar3 == 0) {
    piVar8 = (int *)(defconfig + 8);
    piVar10 = &DAT_00110710;
    do {
      if (*piVar10 <= *piVar8) {
        uVar6 = *(undefined8 *)piVar8;
        *(undefined8 *)(piVar10 + -2) = *(undefined8 *)(piVar8 + -2);
        *(undefined8 *)piVar10 = uVar6;
      }
      piVar8 = piVar8 + 4;
      piVar10 = piVar10 + 4;
    } while (piVar8 != (int *)(__compound_literal_1 + 8));
  }
  else {
    __fprintf_chk(*(undefined8 *)PTR_stderr_0010ffc0,2,"Could not compile regex: %s\n",uriparams);
    uriparams = (undefined *)0x0;
  }
  uVar6 = newclient(0);
  showview(0,uVar6);
  loaduri(uVar6,&local_28);
  updatetitle(uVar6);
  gtk_main();
  while (clients != 0) {
    destroyclient();
  }
  close(spair);
  close(DAT_00112bf4);
  g_free(cookiefile);
  g_free(scriptfile);
  g_free(stylefile);
  g_free(cachedir);
  XCloseDisplay(dpy);
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: _fini

void _fini(void)

{
  return;
}

