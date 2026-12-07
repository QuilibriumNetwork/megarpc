;; The ink between two evm_ink_left calls, returned as 8 big-endian bytes.
(module
  (import "vm_hooks" "write_result" (func $write_result (param i32 i32)))
  (import "vm_hooks" "evm_ink_left" (func $ink (result i64)))
  (memory (export "memory") 1 1)
  (func (export "user_entrypoint") (param $len i32) (result i32)
    (local $a i64)
    (local.set $a (call $ink))
    (local.set $a (i64.sub (local.get $a) (call $ink)))
    (i64.store (i32.const 0) (local.get $a))
    (call $write_result (i32.const 0) (i32.const 8))
    (i32.const 0)))
