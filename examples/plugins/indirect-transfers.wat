(module
  (@custom "xddis.plugin" "{\"api_version\":1,\"id\":\"indirect-transfers\",\"name\":\"Indirect Transfers\",\"version\":\"1.0.0\",\"description\":\"Find indirect calls and jumps whose destination is unresolved in the selected function.\"}")
  (import "xddis_v1" "instruction_flow" (func $flow (param i32) (result i32)))
  (import "xddis_v1" "instruction_address" (func $address (param i32) (result i64)))
  (import "xddis_v1" "emit" (func $emit (param i32 i64 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "Indirect call")
  (data (i32.const 32) "Indirect jump")
  (data (i32.const 64) "No indirect calls or jumps in this function.")

  (func (export "run") (local $index i32) (local $kind i32) (local $found i32)
    (block $done
      (loop $next
        (local.set $kind (call $flow (local.get $index)))
        (br_if $done (i32.eq (local.get $kind) (i32.const -1)))
        (if (i32.or (i32.eq (local.get $kind) (i32.const 2)) (i32.eq (local.get $kind) (i32.const 4)))
          (then
            (local.set $found (i32.const 1))
            (drop (call $emit
              (i32.const 0)
              (call $address (local.get $index))
              (select (i32.const 0) (i32.const 32) (i32.eq (local.get $kind) (i32.const 2)))
              (i32.const 13)))))
        (local.set $index (i32.add (local.get $index) (i32.const 1)))
        (br $next)))
    (if (i32.eqz (local.get $found))
      (then
        (drop (call $emit (i32.const 0) (i64.const -1) (i32.const 64) (i32.const 44)))))))
