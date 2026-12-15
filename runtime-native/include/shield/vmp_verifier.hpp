#pragma once

#include <shield/container/shld_container.hpp>
#include <shield/status.hpp>

namespace shield::container {

// Load-time static bytecode verification for one method. Two
// linear passes over the permuted wire code:
//
//   1. Decode every instruction, record instruction-start PCs,
//      and validate operand bounds: register indices, pool
//      indices, sub-opcode ranges, invoke/new-object argument
//      slot counts against the pool entry, FILL_ARRAY width and
//      payload size, and strictly ascending SWITCH keys.
//   2. Validate every branch/switch target and try-table entry
//      lands exactly on an instruction start (try end may be
//      code_len), and catch type indices are in range.
//
// On success meta.verified is set, which licenses the
// interpreter's unchecked wire_op dispatch loop for this
// method. Any violation returns kInvalidSection and leaves
// verified false, so malformed payloads are rejected at load
// instead of reaching the unchecked path.
Status verify_vmp_method(const VmpIsaTable& isa, const VmpPools& pools,
                         const VmpMethodsTable& table,
                         MethodMeta& meta) noexcept;

}  // namespace shield::container
