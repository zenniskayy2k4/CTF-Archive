(module
  (type (;0;) (func))
  (type (;1;) (func (param i32 i32 i32) (result i32)))
  (type (;2;) (func (param i32 i64 i32) (result i64)))
  (type (;3;) (func (param i32)))
  (type (;4;) (func (result i32)))
  (type (;5;) (func (param i32) (result i32)))
  (func (;0;) (type 0)
    call 26)
  (func (;1;) (type 3) (param i32)
    (local i32 i32 i32 i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 1
    local.get 1
    local.get 0
    i32.store8 offset=15
    block  ;; label = @1
      i32.const 0
      i32.load offset=66056
      i32.const 256
      i32.lt_u
      i32.const 1
      i32.and
      i32.eqz
      br_if 0 (;@1;)
      local.get 1
      i32.load8_u offset=15
      local.set 2
      i32.const 0
      i32.load offset=66056
      local.set 3
      local.get 3
      i32.const 1
      i32.add
      local.set 4
      i32.const 0
      local.get 4
      i32.store offset=66056
      local.get 3
      local.get 2
      i32.store8 offset=66080
    end
    return)
  (func (;2;) (type 4) (result i32)
    (local i32 i32)
    block  ;; label = @1
      block  ;; label = @2
        i32.const 0
        i32.load offset=66056
        i32.const 0
        i32.gt_u
        i32.const 1
        i32.and
        i32.eqz
        br_if 0 (;@2;)
        i32.const 0
        i32.load offset=66056
        i32.const -1
        i32.add
        local.set 0
        i32.const 0
        local.get 0
        i32.store offset=66056
        local.get 0
        i32.load8_u offset=66080
        i32.const 255
        i32.and
        local.set 1
        br 1 (;@1;)
      end
      i32.const 0
      local.set 1
    end
    local.get 1
    i32.const 255
    i32.and
    return)
  (func (;3;) (type 0)
    (local i32 i32 i32 i32 i32 i32 i32 i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    i32.const 12
    i32.store offset=12
    block  ;; label = @1
      loop  ;; label = @2
        local.get 0
        i32.load offset=12
        i32.const 0
        i32.gt_s
        i32.const 1
        i32.and
        i32.eqz
        br_if 1 (;@1;)
        i32.const 0
        i32.load offset=66052
        i64.extend_i32_u
        i64.const 1103515245
        i64.mul
        i64.const 12345
        i64.add
        i64.const 2147483647
        i64.and
        i32.wrap_i64
        local.set 1
        i32.const 0
        local.get 1
        i32.store offset=66052
        local.get 0
        i32.const 0
        i32.load offset=66052
        local.get 0
        i32.load offset=12
        i32.const 1
        i32.add
        i32.rem_u
        i32.store offset=8
        local.get 0
        i32.load offset=12
        local.set 2
        local.get 0
        i32.const 66000
        local.get 2
        i32.const 2
        i32.shl
        i32.add
        i32.load
        i32.store offset=4
        local.get 0
        i32.load offset=8
        local.set 3
        i32.const 66000
        local.get 3
        i32.const 2
        i32.shl
        i32.add
        i32.load
        local.set 4
        local.get 0
        i32.load offset=12
        local.set 5
        i32.const 66000
        local.get 5
        i32.const 2
        i32.shl
        i32.add
        local.get 4
        i32.store
        local.get 0
        i32.load offset=4
        local.set 6
        local.get 0
        i32.load offset=8
        local.set 7
        i32.const 66000
        local.get 7
        i32.const 2
        i32.shl
        i32.add
        local.get 6
        i32.store
        local.get 0
        local.get 0
        i32.load offset=12
        i32.const -1
        i32.add
        i32.store offset=12
        br 0 (;@2;)
      end
    end
    return)
  (func (;4;) (type 0)
    (local i32 i32)
    i32.const 0
    i32.load offset=66060
    local.set 0
    local.get 0
    i32.const 1
    i32.add
    local.set 1
    i32.const 0
    local.get 1
    i32.store offset=66060
    local.get 0
    i32.load8_u offset=65536
    i32.const 255
    i32.and
    call 1
    return)
  (func (;5;) (type 0)
    i32.const 0
    i32.load offset=66064
    call 2
    i32.const 255
    i32.and
    i32.add
    i32.load8_u
    i32.const 255
    i32.and
    call 1
    return)
  (func (;6;) (type 0)
    (local i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.add
    i32.const 255
    i32.and
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;7;) (type 0)
    (local i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.sub
    i32.const 255
    i32.and
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;8;) (type 0)
    (local i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.xor
    i32.const 255
    i32.and
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;9;) (type 0)
    (local i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.or
    i32.const 255
    i32.and
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;10;) (type 0)
    (local i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.and
    i32.const 255
    i32.and
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;11;) (type 0)
    (local i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.const 255
    i32.and
    i32.const 7
    i32.and
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.shl
    i32.const 255
    i32.and
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;12;) (type 0)
    (local i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.const 255
    i32.and
    i32.const 7
    i32.and
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.shr_s
    i32.const 255
    i32.and
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;13;) (type 0)
    (local i32 i32 i32 i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.const 255
    i32.and
    i32.const 7
    i32.and
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.shl
    local.set 1
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.set 2
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    local.set 3
    local.get 1
    local.get 2
    i32.const 8
    local.get 3
    i32.sub
    i32.shr_s
    i32.or
    i32.const 255
    i32.and
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;14;) (type 0)
    (local i32 i32 i32 i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.const 255
    i32.and
    i32.const 7
    i32.and
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.shr_s
    local.set 1
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.set 2
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    local.set 3
    local.get 1
    local.get 2
    i32.const 8
    local.get 3
    i32.sub
    i32.shl
    i32.or
    i32.const 255
    i32.and
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;15;) (type 0)
    (local i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.const 1
    i32.or
    i32.rem_s
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;16;) (type 0)
    (local i32 i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 0
    local.get 0
    global.set 0
    local.get 0
    call 2
    i32.store8 offset=15
    local.get 0
    call 2
    i32.store8 offset=14
    local.get 0
    i32.load8_u offset=14
    i32.const 255
    i32.and
    local.get 0
    i32.load8_u offset=15
    i32.const 255
    i32.and
    i32.eq
    local.set 1
    i32.const 1
    i32.const 0
    local.get 1
    i32.const 1
    i32.and
    select
    i32.const 255
    i32.and
    call 1
    local.get 0
    i32.const 16
    i32.add
    global.set 0
    return)
  (func (;17;) (type 5) (param i32) (result i32)
    (local i32 i32 i32 i32 i32 i32 i32)
    global.get 0
    i32.const 16
    i32.sub
    local.set 1
    local.get 1
    global.set 0
    local.get 1
    local.get 0
    i32.store offset=8
    block  ;; label = @1
      block  ;; label = @2
        local.get 1
        i32.load offset=8
        call 18
        i32.const 38
        i32.ne
        i32.const 1
        i32.and
        i32.eqz
        br_if 0 (;@2;)
        local.get 1
        i32.const 0
        i32.store offset=12
        br 1 (;@1;)
      end
      i32.const 65924
      local.set 2
      i32.const 66000
      local.get 2
      i32.const 68
      memory.copy
      local.get 1
      i32.load offset=8
      local.set 3
      i32.const 0
      local.get 3
      i32.store offset=66064
      block  ;; label = @2
        loop  ;; label = @3
          i32.const 0
          i32.load offset=66060
          i32.const 387
          i32.lt_u
          i32.const 1
          i32.and
          i32.eqz
          br_if 1 (;@2;)
          i32.const 0
          i32.load offset=66060
          local.set 4
          local.get 4
          i32.const 1
          i32.add
          local.set 5
          i32.const 0
          local.get 5
          i32.store offset=66060
          local.get 1
          local.get 4
          i32.load8_u offset=65536
          i32.const 255
          i32.and
          i32.const 13
          i32.rem_s
          i32.store offset=4
          local.get 1
          i32.load offset=4
          local.set 6
          i32.const 66000
          local.get 6
          i32.const 2
          i32.shl
          i32.add
          i32.load
          call_indirect (type 0)
          call 3
          br 0 (;@3;)
        end
      end
      local.get 1
      call 2
      i32.const 255
      i32.and
      i32.store offset=12
    end
    local.get 1
    i32.load offset=12
    local.set 7
    local.get 1
    i32.const 16
    i32.add
    global.set 0
    local.get 7
    return)
  (func (;18;) (type 5) (param i32) (result i32)
    (local i32 i32 i32)
    local.get 0
    local.set 1
    block  ;; label = @1
      block  ;; label = @2
        local.get 0
        i32.const 3
        i32.and
        i32.eqz
        br_if 0 (;@2;)
        block  ;; label = @3
          local.get 0
          i32.load8_u
          br_if 0 (;@3;)
          local.get 0
          local.get 0
          i32.sub
          return
        end
        local.get 0
        local.set 1
        loop  ;; label = @3
          local.get 1
          i32.const 1
          i32.add
          local.tee 1
          i32.const 3
          i32.and
          i32.eqz
          br_if 1 (;@2;)
          local.get 1
          i32.load8_u
          br_if 0 (;@3;)
          br 2 (;@1;)
        end
      end
      loop  ;; label = @2
        local.get 1
        local.tee 2
        i32.const 4
        i32.add
        local.set 1
        i32.const 16843008
        local.get 2
        i32.load
        local.tee 3
        i32.sub
        local.get 3
        i32.or
        i32.const -2139062144
        i32.and
        i32.const -2139062144
        i32.eq
        br_if 0 (;@2;)
      end
      loop  ;; label = @2
        local.get 2
        local.tee 1
        i32.const 1
        i32.add
        local.set 2
        local.get 1
        i32.load8_u
        br_if 0 (;@2;)
      end
    end
    local.get 1
    local.get 0
    i32.sub)
  (func (;19;) (type 3) (param i32))
  (func (;20;) (type 3) (param i32))
  (func (;21;) (type 4) (result i32)
    i32.const 66336
    call 19
    i32.const 66340)
  (func (;22;) (type 0)
    i32.const 66336
    call 20)
  (func (;23;) (type 5) (param i32) (result i32)
    i32.const 1)
  (func (;24;) (type 3) (param i32))
  (func (;25;) (type 5) (param i32) (result i32)
    (local i32 i32 i32)
    block  ;; label = @1
      local.get 0
      br_if 0 (;@1;)
      i32.const 0
      local.set 1
      block  ;; label = @2
        i32.const 0
        i32.load offset=66344
        i32.eqz
        br_if 0 (;@2;)
        i32.const 0
        i32.load offset=66344
        call 25
        local.set 1
      end
      block  ;; label = @2
        i32.const 0
        i32.load offset=66344
        i32.eqz
        br_if 0 (;@2;)
        i32.const 0
        i32.load offset=66344
        call 25
        local.get 1
        i32.or
        local.set 1
      end
      block  ;; label = @2
        call 21
        i32.load
        local.tee 0
        i32.eqz
        br_if 0 (;@2;)
        loop  ;; label = @3
          block  ;; label = @4
            block  ;; label = @5
              local.get 0
              i32.load offset=76
              i32.const 0
              i32.ge_s
              br_if 0 (;@5;)
              i32.const 1
              local.set 2
              br 1 (;@4;)
            end
            local.get 0
            call 23
            i32.eqz
            local.set 2
          end
          block  ;; label = @4
            local.get 0
            i32.load offset=20
            local.get 0
            i32.load offset=28
            i32.eq
            br_if 0 (;@4;)
            local.get 0
            call 25
            local.get 1
            i32.or
            local.set 1
          end
          block  ;; label = @4
            local.get 2
            br_if 0 (;@4;)
            local.get 0
            call 24
          end
          local.get 0
          i32.load offset=56
          local.tee 0
          br_if 0 (;@3;)
        end
      end
      call 22
      local.get 1
      return
    end
    block  ;; label = @1
      block  ;; label = @2
        local.get 0
        i32.load offset=76
        i32.const 0
        i32.ge_s
        br_if 0 (;@2;)
        i32.const 1
        local.set 2
        br 1 (;@1;)
      end
      local.get 0
      call 23
      i32.eqz
      local.set 2
    end
    block  ;; label = @1
      block  ;; label = @2
        block  ;; label = @3
          local.get 0
          i32.load offset=20
          local.get 0
          i32.load offset=28
          i32.eq
          br_if 0 (;@3;)
          local.get 0
          i32.const 0
          i32.const 0
          local.get 0
          i32.load offset=36
          call_indirect (type 1)
          drop
          local.get 0
          i32.load offset=20
          br_if 0 (;@3;)
          i32.const -1
          local.set 1
          local.get 2
          i32.eqz
          br_if 1 (;@2;)
          br 2 (;@1;)
        end
        block  ;; label = @3
          local.get 0
          i32.load offset=4
          local.tee 1
          local.get 0
          i32.load offset=8
          local.tee 3
          i32.eq
          br_if 0 (;@3;)
          local.get 0
          local.get 1
          local.get 3
          i32.sub
          i64.extend_i32_s
          i32.const 1
          local.get 0
          i32.load offset=40
          call_indirect (type 2)
          drop
        end
        i32.const 0
        local.set 1
        local.get 0
        i32.const 0
        i32.store offset=28
        local.get 0
        i64.const 0
        i64.store offset=16
        local.get 0
        i64.const 0
        i64.store offset=4 align=4
        local.get 2
        br_if 1 (;@1;)
      end
      local.get 0
      call 24
    end
    local.get 1)
  (func (;26;) (type 0)
    i32.const 65536
    global.set 2
    i32.const 0
    i32.const 15
    i32.add
    i32.const -16
    i32.and
    global.set 1)
  (func (;27;) (type 4) (result i32)
    global.get 0
    global.get 1
    i32.sub)
  (func (;28;) (type 4) (result i32)
    global.get 2)
  (func (;29;) (type 4) (result i32)
    global.get 1)
  (func (;30;) (type 3) (param i32)
    local.get 0
    global.set 0)
  (func (;31;) (type 5) (param i32) (result i32)
    (local i32 i32)
    global.get 0
    local.get 0
    i32.sub
    i32.const -16
    i32.and
    local.tee 1
    global.set 0
    local.get 1)
  (func (;32;) (type 4) (result i32)
    global.get 0)
  (table (;0;) 14 14 funcref)
  (memory (;0;) 258 258)
  (global (;0;) (mut i32) (i32.const 65536))
  (global (;1;) (mut i32) (i32.const 0))
  (global (;2;) (mut i32) (i32.const 0))
  (export "memory" (memory 0))
  (export "__wasm_call_ctors" (func 0))
  (export "check_flag" (func 17))
  (export "__indirect_function_table" (table 0))
  (export "fflush" (func 25))
  (export "emscripten_stack_init" (func 26))
  (export "emscripten_stack_get_free" (func 27))
  (export "emscripten_stack_get_base" (func 28))
  (export "emscripten_stack_get_end" (func 29))
  (export "_emscripten_stack_restore" (func 30))
  (export "_emscripten_stack_alloc" (func 31))
  (export "emscripten_stack_get_current" (func 32))
  (elem (;0;) (i32.const 1) func 4 5 6 7 8 9 10 11 12 13 14 15 16)
  (data (;0;) (i32.const 65536) "\00\01\04\0d\03\04\05\0a\0b\ae\0c\0b\0b#\0c\06\06\08\09\c4\01\09\07\0e\0c\01\1c\05\04\0a%\05\03S\0b\06\06\01\1b\01\05\02\06\0b\0c\00\00\09\15\07\03\04\07\03\d6\08\0b\0b$\00\0c\0c\0a\09\03\04\00\04\8f\0a\04\07\05\0a\02\08\17\04\0b\0a3\04\0b\01\0a\05\06\02\07\0a|\0c\03\0b\19\04\09\11\01\08\03k\00\09\08\1f\06\00\06\09\0a\dc\0a\0b\01\09\02\02\10\06\0a\0b;\01\08\01%\09\0c\19\04\05\02\17\01\01\b6\09\08\02\04\05\02\00\03\03\0a\00\07\0b\06\f4\06\00\0a\02\04\02\02\18\01\0b\0a\1d\03\0c\9d\07\02\06\0c\07\0a\0b\12\0c\0c\08\1b\02\01\90\0c\08\0c\0c \0b\02\0b\0b\00\04f\07\01\09\09\0a\0b\02\02\0a\19\0c\0c\06\14\07\04\01\04\01f\0a\04\06\13\05\08\0f\07\08\09\03\00\04\c3\03\0b\08\07\1c\0a\08!\06\09\07\07\03\0b#\08\0c\01\06\22\00\03\05\07\0bL\01\02\05\0f\08\0b\1e\02\06\0b\1a\01\05\a2\08\09\07\07\16\0c\06\1b\0b\09\01\1a\0a\0c\0f\09\03\09\05\0f\07\04\05\09\02\8c\0b\07\04\08\01\08\1b\0c\07\01\0b\03\06\cf\02\07\08\01 \01\07!\09\09\06\0a\01\049\07\02\0b\04\06\03\0a\08\09\09\08\10\05\0a\81\05\0c\09\00\0c\00\02\04\0b\0a\17\01\06\03\18\02\0b\02\09\05\cc\0b\00\02\16\0a\00\17\00\01\01\f6\05\05\03\1a\05\0b\07\0b\09\09\08\03\03$\03\04\0a\00\01\00\00\00\02\00\00\00\03\00\00\00\04\00\00\00\05\00\00\00\06\00\00\00\07\00\00\00\08\00\00\00\09\00\00\00\0a\00\00\00\0b\00\00\00\0c\00\00\00\0d\00\00\00\ef\be7\13\00\00\00\00\00\00\00\00\00\00\00\00"))
