# DW2 large-memory plan

**Status:** decided by Mike 2026-11-12 (§3). M1 is done. M2 is done at the development tier: the direct map, usercopy through it, SMEP/SMAP (§5.1–§5.2) and the RAM-sized role table (§5.3), each with its independent review. M3 is done at the development tier (§6.9), with its independent review (§6.9a). M4 is done at the development tier: batched publication (§7) and, as M4b, calls made in steps so the global locks are held one step at a time (§7.2), each with its independent review. M6 is done at the development tier (§8.10), with its independent review (§8.11). M5's seven steps are built and checked at the development tier (§10.18), and so is step 8, which Mike added on 2026-11-15: the wake that bounds how long owed finalization waits for its next step (§10.19, revision 3 as built). Mike had the probe for the wake built the same day (§10.19, the probe): it shows the wake sent and the gap at about 5 ms against 14 to 22 ms without it. **M5 is done at the development tier: closed by Mike, 2026-11-15** (§10.18), with the check's one-second deadline left as it is and the steps a BSP syscall takes accepted (§9). **M7 is started** (Mike, 2026-11-15): its first step, the buddy allocator, is built and checked at the development tier (§12.2, as built, Deepwyrm `1aeb551`); step 2, the role table, is designed in §12.3 and §12.4 and approved ("Approve, build 2a"); **2a is built and merged** (Deepwyrm `c19513d`, 2026-11-16; §12.6, as built): within 4% of the kernel before it on every call, counted in guest instructions; the four-CPU icount boot then found a kernel stop in the BSP's timer re-arm, **fixed and merged** (Deepwyrm `18fed40`, 2026-11-16; §12.7); 2b's first build, in chunks, cost 16 to 41% more guest instructions per step and is not merged (§12.9); **its revision, the table's pieces mapped at one virtual range, is built and merged** (Deepwyrm `9d62d5c`, 2026-11-16; §12.9, as built): within 0.6% of the kernel before it on map, unmap, protect, commit and finalize; step 3 is designed in §12.10 and approved; its part 1, a fragmented guest in the check, is built and measured (Deepwyrm `269843f`, Wyrmroot `3ffdee3`): the same 448 MiB eager object costs 59 to 123% more instructions to map, protect and unmap in 10,171 runs than in one; **part 2, the index, is built and merged** (Deepwyrm `9114920`, 2026-11-16; §12.10, part 2 as built): the same object now costs 8 to 20% more than in one run, and its close no longer frees every run in one hold; step 3b, allocating a fragmented backing in steps, is designed in §12.11 and approved; **its part 2, items 1 to 10, is built and merged** (Deepwyrm `42159ae`, 2026-11-16; §12.11, part 2 as built): the first hold of a fragmented create fell from 21.6 million instructions to 13 thousand, and no create step is longer than the boot's longest step; **item 11, one finalize step in one hold of the runtime lock, is built and merged** (Deepwyrm `2ebf6ba`, Wyrmroot `b53b404`, 2026-11-16; §12.11, item 11 as built), which completes step 3b; step 4 is designed in §12.12 and approved by Mike (2026-11-16, "Approve all four"): a count, then the cheaper paths it selects; M7 closes without compaction (§9 holds what would reopen it). Commits made between the reboot of 2026-11-15 and 2026-11-16 were re-signed on 2026-11-16, so this plan cites their old hashes: the root repository's [`RESIGN_2026-11-10_RECORD.md`](../../records/repository-maintenance/RESIGN_2026-11-10_RECORD.md) §9 and its hash map give the new ones (`2ebf6ba` is now `48d2612`, Wyrmroot `b53b404` is now `cd76d8a`). Step times in this plan taken from QEMU wall time do not compare builds reliably; §12.5 says why and what replaces them. **M7 is done at the development tier: closed 2026-11-17** on Mike's word ("Go in order", to the coordinator's order of cleaning the host, closing M7, pushing, then designing M8), with step 4 built and timed under KVM and the final boots of §12.13. M8 is next. **Pushed 2026-11-17** on Mike's word ("Go in order"): Deepwyrm `main` at `e3ed553` and Wyrmroot at `da9115b`, over HTTPS, Deepwyrm first; 81 and 11 commits, all with good signatures, each remote an ancestor of the local `main`. **M8 is started** (2026-11-17): the two KVM findings at its entry are fixed (§13.2), and its design (§13) is approved by Mike (2026-11-17, "1. Approved"). **Step 0 is built and merged** (Deepwyrm `ed72f34`, Wyrmroot `dfa8367`, 2026-11-17; §13.10): four CPUs under KVM pass the check 20 boots of 20 and one CPU 10 of 10. **Step 1, the measurement, is built and merged** (Deepwyrm `a52625a`, Wyrmroot `a0c2b5e`, 2026-11-17; §13.11): under KVM a first touch costs about 14 µs, 40% of it a boundary check that a fault runs and a syscall does not, and takes the runtime lock six times; three jobs at once reach 1.34 times one job's rate. The designs of steps 2 and 3 from those numbers (§13.12, §13.13) are **approved by Mike** (2026-11-18, "Approve all four", §13.14). **Step 2 and step 3 parts a to d are built and merged** (Deepwyrm `f1cfca0`, Wyrmroot `038d8c2`, 2026-11-18; §13.15): one job's first touch under KVM is about 2.4 µs where it was 15.2, a create or commit is refused only when no owed work could admit it, and three jobs at once are now bound by the runtime lock alone. **Step 3 part e is built and merged** (§13.17): one job's first touch is about 1.2 µs, served under the paging lock alone inside a window admitted ahead. **Step 3 is closed** (Mike, 2026-11-18, "B then A"; §13.18): three jobs at once are now bound by the paging lock, whose scope is stage M8b. Of M8's carried items (§13.8) the reservation-slot wait is built and the loaded-host boots are closed (§13.19); and Mike decided the four that §13.8 left to M8's exit on 2026-11-19 (§13.20): the `test-support` guest-test stack is deleted (Deepwyrm `5288dba`), one Low item is accepted and two are closed. **M8 is done at the development tier: closed by Mike, 2026-11-19** (§13.21: 10 final boots on Deepwyrm `5288dba`, Wyrmroot `8aaf00e`). The cleanup step's scope A is built and merged (§14.1, Deepwyrm `872da10`; Mike, 2026-11-19: "Do C"). **M8b step 1 is built and merged** (§15.5, Deepwyrm `9b6235a`, Wyrmroot `6b7d9a0`; Mike, 2026-11-19: "go for step 1"); **step 2, commit ahead of a stream, is built and merged** (§15.7, Deepwyrm `788661d`, Wyrmroot `177e45a`; Mike, 2026-11-19: "Build step 2", then "Merge it"): three streams at once take 2.9 µs a page where they took 4.6 to 4.7, and one stream is 1 to 2% slower. **The report's split of P's holds by owner is built and merged** (§15.8, Deepwyrm `a78085d`; Mike, 2026-11-19: "1"): with three streams at once, unmap holds P exclusively for 64% of the exclusive time. **M8b is done at the development tier: closed by Mike, 2026-11-19** (§15.9, Deepwyrm `f3d0c9a`, Wyrmroot `7325375`), at step 2, with the report fixes kept and the unmap step dropped. The xtask plan commands are deleted (Deepwyrm `438d9f3`; Mike, 2026-11-19: "Xtask commands go"). Deepwyrm `50473f1` and Wyrmroot `8aaf00e` were pushed on 2026-11-18; every commit after them is signed except those from the two merges of §15.7 on, made while the signing key was locked; they are re-signed before any push. **M9 is done at the development tier** (§16.10, Deepwyrm `e19f1c3`, Wyrmroot `52972f9`, SDK `8cf2258`; built on Mike's word of 2026-11-29, "complete the memory stack. Do not stop until it's done", with the coordinator's decisions in his place listed in §16.9 and §16.10). **M10 is done at the development tier** (§18.5, Deepwyrm `56a6767`, Wyrmroot `7f6c11c`): a first touch of on-demand memory is served with a 2 MiB page where it can be, about 60 ns a page for one stream under KVM against about 1,150. **Cleanup B is done** (§19, Deepwyrm `50b3be7`). **Every stage of this plan is built at the development tier** (§19); nothing is signed or pushed, and no stage has had a milestone-tier run.

**Goal:** Wyrmroot is meant to run on real machines with 64 GiB of RAM or more. On those machines one program should be able to use most of that memory. The kernel's bookkeeping should grow with the RAM installed, not with constants chosen for a small QEMU guest. The cost of a request should follow what a program actually touches.

Today one shell job gets 16 MiB, and the kernel itself would stop well short of 64 GiB even with that budget removed. This plan lists every limit found, in the order a large job would hit them, and stages the fixes so that each stage is useful on its own.

## 1. Limits today

Found by reading Deepwyrm `d26bd40` and Wyrmroot `eaa759a`. The timings come from the D7 diagnostic run in QEMU.

| # | Limit | Where | What breaks at 64 GiB |
|---|---|---|---|
| L1 | A job's budget: 4096 pages (16 MiB), 4 MemoryObjects, 10 mapping slots (3 used by its image) | Wyrmroot `system-init/src/jobs.rs` (`JOB_MEMORY_PAGES`, `JOB_MEMORY_OBJECTS`); Deepwyrm `REGION_SLOTS` | Policy. It is the first wall a job hits, but the cheapest to raise. The `MEMORY_PAGES` limit is a `u32` of pages, so the ABI allows up to 16 TiB |
| L2 | One map call publishes at most 4096 pages (16 MiB). The page-table journal records every page, about 105 bytes per page, in static storage sized for that ceiling (about 420 KiB) | `activation/primordial.rs` (`PRIMORDIAL_MAX_USER_MAPPING_PAGES`), `mm/journal.rs` | A 1 GiB map would need about 27 MiB of journal; 64 GiB, about 1.7 GiB |
| L3 | A MemoryObject's backing is one physically contiguous run | `activation/user_access.rs` `allocate_zeroed_backing` → `roles.allocate(page_count)` | A large object needs a hole of its full size. Fragmentation refuses it long before RAM runs out, and the machine's own holes (firmware, MMIO, the PCI hole below 4 GiB) cap a single object at the largest usable range |
| L4 | The free list holds at most 128 ranges, the same constant as the boot memory map | `memory/physical.rs` `PhysicalFrameAllocator<RANGE_CAPACITY>`, `lib.rs` `BOOTSTRAP_FRAME_RANGE_CAPACITY` = 128 | A free that would create a 129th hole fails with `CapacityExceeded`. Some callers panic on a failed free (for example the backing rollback in `allocate_zeroed_backing`). Long-running systems with interleaved small and large frees will reach it. Firmware maps on large machines can also come close to 128 usable entries |
| L5 | 4096 frame-role slots for the whole kernel, one per allocation, including every page-table frame | `lib.rs` `BOOTSTRAP_FRAME_ROLE_CAPACITY` | Mapping 64 GiB in 4 KiB pages needs about 32,800 page-table frames on its own |
| L6 | No direct map. The kernel reaches a physical frame through one temporary page-table entry: install it, `invlpg`, write 512 words, clear it | `mm/transition/private.rs` `with_frame`, `zero_frame_unchecked` | Zeroing costs about 6 µs per page beyond a fixed cost: 4 MiB took 50.4 ms and 8 MiB 56.7 ms. At that rate 1 GiB takes about 1.6 s and 64 GiB about 100 s, all under the global locks (D7's R1). The fixed cost of about 44 ms per new arena is not yet explained |
| L7 | Everything is eager: a map allocates, zeroes and publishes every page before it returns. A user page fault is reported as an exception, never served | `arch/x86_64/exceptions.rs`; D7 | `malloc` reserving a large arena pays for all of it at once, even if it touches little |
| L8 | 4 KiB pages only | DW0 plan §2.14 ("large pages are optional optimization work") | 512 times more page-table frames, journal entries and TLB misses than 2 MiB pages would need |
| L9 | The kernel graph check walks at most 256 table frames | `mm/activation.rs` `MAX_DEEP_TABLE_FRAMES` | Not a user limit today. A direct map built from 4 KiB pages would exceed it; one built from 1 GiB or 2 MiB pages fits |

What scales already: the frame allocator keeps no per-frame metadata, so its size does not grow with RAM. Physical addresses are checked against the CPU's reported width, up to 52 bits. The ABI's limit is per page, not per byte.

## 2. Stages

Each stage is a Deepwyrm change with its own tests, and each is useful without the ones after it. M1 is a correctness fix even at today's sizes. M2–M4 remove the scaling walls. M5 is the Wyrmroot policy that uses them.

| Stage | Change | Removes | ABI |
|---|---|---|---|
| **M1** | Make a failed free impossible. Every allocator run holds one role slot for its whole life and is freed whole, and an allocation never adds a free range. So the free list never holds more than the initial ranges plus the live runs (`free_range_bound`, with its proof, in `memory/physical.rs`), and production sizes it to that bound. The same bound covers boot reservations that split usable ranges, which could also fail the boot before. **Done 2026-11-12.** Sizing the role table and the free list from installed RAM moved to M2: storage carved from RAM needs the direct map to reach it | L4; L5 moves to M2 | none |
| **M2** | Size the frame-role table and the free list from installed RAM, carving their storage from usable RAM through the direct map. A direct map: all usable RAM mapped once in the kernel half, read-write, no-execute, supervisor-only, built from 1 GiB pages where the CPU has them (`pdpe1gb`) and 2 MiB pages otherwise. Zeroing uses `rep stosq` through it. The temporary window stays only for the bootstrap paths that run before the direct map exists. SMAP and SMEP are enabled with it | L5, L6, keeps L9 satisfied | none |
| **M3** | Scattered backing: a MemoryObject is backed by a bounded list of runs (extents), allocated largest-first, so a large object needs free memory, not a large hole. Reclamation and finalization (DW0 D0 §5) carry the list | L3 | none |
| **M4** | Chunked publication: a map call publishes in batches of at most the journal's capacity. Each batch is a complete D7 journal. If a later batch fails, the call unmaps the batches it already published and returns the error, so the call is still all-or-nothing as userspace sees it. The global locks are released between batches, which also bounds the lock-hold time (R1) | L2 | none |
| **M5** | Wyrmroot: init gives a job a budget derived from installed RAM (Mike to set the rule, for example half of RAM less the resident set), more MemoryObjects, and the D6 mapping slots. The SDK layer drops the four-arena scheme for one `mmap` per large allocation | L1 | Wyrmroot policy only |
| **M6** | Allocate on first touch: a map of anonymous memory reserves the range and publishes nothing; the first touch allocates, zeroes and maps the page, charged to the job's budget then. A fault the kernel cannot serve (budget spent, no frames) is delivered as today's exception. This shrinks M4's job to maps of existing objects | L7 | a map flag or object kind for lazily backed memory, and the fault outcome, in the schema |
| **M7** | Fragmentation that stays fast (§6.8): the buddy allocator with the smaller role table, the object index for fragmented eager backings, then compaction. Carries M3 R1 and R4 and M4b R2 (§9) | L3's slow path | none |
| **M8** | Lock scope and accounting: per-group usage counters instead of the linear registry scan, and a first touch that does not serialise every CPU on the global T (the yield at safe points moved to M5, §10.1). Carries the M6 open items (§9) | — | none |
| **M8b** | The paging lock's scope: first touches in different address spaces do not serialise on P. §13.18's option C is its starting outline; it gets its own design, read and reviewed as one thing (Mike, 2026-11-18) | — | none |
| **M9** | Overcommit and the OOM killer, as Linux handles them, tailored to Deepwyrm (Mike, 2026-11-13; §11). Carries M6's overcommit (§9) | — | a low-memory signal; Wyrmroot policy |
| **Cleanup B** | Every item the production kernel compiles and never uses is deleted, moved under `cfg(test)` or kept with a reason, and the module-wide `allow(dead_code)` attributes come off (§14, scope B; Mike, 2026-11-19: "Do C"). Its own design first. Listed here until Mike places it after M8b or after M9 | — | none |
| later | 2 MiB user pages for objects whose backing has 2 MiB-aligned runs (needs M3) | L8 | none |

Order: M1, then M2, then M3, M4 and M6 (M6 after M3, since it allocates into scattered backing), then M5. Then M7, M8 and M9 (Mike, 2026-11-13), with M8b after M8 and before M9 (Mike, 2026-11-18). M2, M3 and M6 change the boot path, object finalization and fault handling, so each needs the independent security review of CLAUDE.md §1. M2 especially: a direct map gives the kernel a writable alias of every user page, which widens what a kernel bug can reach. Its mappings must be supervisor-only and no-execute. Deepwyrm currently clears CR4.SMAP at entry (`arch/x86_64/entry.rs`) and does not set SMEP. A direct map raises the value of both, so M2's review should decide whether they are enabled with it.

## 3. Decisions (Mike, 2026-11-12)

1. **Direct map, with SMAP and SMEP:** yes to both (M2).
2. **Allocate on first touch:** yes, as stage M6, not deferred.
3. **The job budget rule:** both: a fraction of installed RAM, capped or overridden by a size in the platform config (M5). **The fraction (Mike, 2026-11-13):** half of the RAM free at boot, after the kernel and resident services, for each job, capped by the platform config's size when one is set.
4. **Order:** M1 now; then SQLite; then M2–M6 before any port that needs large memory.

## 4. Sources used

- Deepwyrm code at `d26bd40`: `memory/physical.rs`, `memory/frame_roles/manager.rs`, `arch/x86_64/mm/transition/private.rs`, `arch/x86_64/mm/activation/{primordial.rs, user_access.rs, graph.rs}`, `arch/x86_64/mm/journal.rs`, `arch/x86_64/exceptions.rs`, `lib.rs`.
- `DW0_IMPLEMENTATION_PLAN.md` §2.14, `DW0_D0_OBJECT_HANDLE_CONTRACT.md` §5.
- Root [`TOOLCHAIN_POSIX_LAYER_DESIGN.md`](../../plans/toolchain/TOOLCHAIN_POSIX_LAYER_DESIGN.md) §5 and §8 (D6, D7), and the D7 review (`.tmp/toolchain-review/d7-journal-review.md`).
- Not read for this draft: `DW1_S2K_RUNTIME_AUTHORITY_DESIGN.md` in full. M2 changes the kernel's physical-access boundaries, so its implementation must read that design first.

## 5. M2 as built (2026-11-12)

### 5.1 The direct map (Deepwyrm `fb395be`)

- **What it covers:** exactly the allocator's initial ranges, mapped at `0xffff_8000_0000_0000 + physical` (PML4 slots 256–383, so at most 64 TiB of physical address space; a boot whose allocator owns memory above that stops). Nothing else is mapped: not the kernel image, the boot modules, firmware tables or devices. Those keep the per-CPU scratch window.
- **Leaves:** read-write, no-execute, supervisor-only. 1 GiB pages where the CPU has `pdpe1gb`, 2 MiB pages otherwise, and 4 KiB pages only at a range's unaligned ends, so no page reaches outside a range.
- **Build:** the deep-root build fills the map and maps it before activation. The PML4 entries exist before `KernelHalfBinding` captures the kernel half, so every root shares them.
- **Graph check:** accepts a direct-map leaf only with the exact flags, mapping `virtual - base`, inside one range, and as a 1 GiB page only when the CPU has them. The leaves must cover the ranges exactly, which is checked by summing their bytes. A map that overlaps the kernel image is refused. `MAX_DEEP_TABLE_FRAMES` rose from 256 to 2048 (L9). A machine without 1 GiB pages and with more than about 1.9 TiB would exceed it and stop at boot.
- **After activation:** page-table entries, zeroing (`rep stosq`) and physical byte copies of allocator frames go through the map.
- **No second memory type:** a UC leaf over direct-mapped RAM is refused. So the VT-d table pool moved onto the map, as WB, and flushes the line of each entry it writes or reads (`clflush` + `mfence`), for units that do not snoop, as Linux does. Its 64 UC leaves are gone.
- **Cost:** dev-boot `--check --sdk` time is unchanged (40 s).

### 5.2 Usercopy and SMEP/SMAP (Deepwyrm `7e2d64c`, Wyrmroot `6e0f0e6`)

- **Usercopy:** every copy re-walks each pinned, preflighted page and copies through the direct map. This covers deferred outputs and the atomic-wait load. The kernel never dereferences a user address, and a copy no longer needs CR3 to hold the target root.
- **New refusal:** preflight refuses a user page with no direct-map address, such as mapped device registers.
- **SMEP and SMAP:** each CPU turns them on, where it has them, when it installs its syscall boundary. The first CPU's set is recorded, and a CPU with a different set fails its install. The IF-clear boundary check also requires the recorded bits to stay set. AC is never set, because no STAC window exists.
- **dev-boot CPU:** dev-boot now gives the guest `qemu64,+pdpe1gb,+smep,+smap`.

### 5.2a Security review of 5.1–5.2

**Reviewer:** Claude Opus 5.5 (low effort), 2026-11-12, at Deepwyrm `fb395be` and `7e2d64c` (base `ae3c872`) and Wyrmroot `6e0f0e6`. Method: code reading plus the host unit tests; no guest runs. No Critical defect.

- **D1 (High, confirmed): fixed.**
  - The defect: user code may set RFLAGS.AC, interrupt delivery keeps it, and only SYSCALL cleared it. So interrupt and exception handlers entered from such a thread ran with SMAP lifted. Before M2, it also let an e1 stop rendezvous halt the CPU on its AC check.
  - The fix: every stub now clears AC (`e57eb60`).
  - The regression test: the timer handler fails closed on AC (`b5670ea`), and `bin/cpu-hog` spins with AC set (Wyrmroot `6c5170f`). With the check but without the stub fix, dev-boot stopped on "timer interrupt handler entered with RFLAGS.AC set"; with the fix it passes.
- **R1 (High risk), Meltdown: resolved by Mike's decision (2026-11-12) to refuse affected CPUs.**
  - The risk: every root maps all allocator RAM supervisor-only, and there is no KPTI. Before M2 the kernel image was already exposed the same way.
  - The decision: an Intel CPU without RDCL_NO in IA32_ARCH_CAPABILITIES fails its syscall-boundary install, before any user code runs. KPTI would be needed only to support such CPUs.
- **R2 (Low), indirect SMAP evidence: fixed.** The kernel reports on serial which protections every CPU runs with. dev-boot requires `smep and smap on`, and the guest CPU has both. A CPU without SMEP or SMAP still boots, without that protection, and the serial line says so.
- **R3 (Low), accepted:** the AP trampoline page has a writable direct-map alias. Its executable identity mapping is retired once the APs park.
- **R4 (Low), accepted:** 1 GiB pages are gated on the bootstrap CPU's CPUID only. Every CPU in one machine reports the same paging features.
- **R5 (Low), accepted:** a memory map fragmented enough to exceed 2048 tables stops the boot; it is not unsafe. The quadratic edge lookup affects only boot time.
- **R6 (Low), accepted:** a large leaf could straddle an MTRR boundary only inside one usable range, and usable RAM is write-back throughout.
- **R7 (Low), intended:** usercopy refuses user pages that are not allocator RAM.
- **R8 (Low): fixed.** The layout check now tests a kernel segment's whole interval.
- **R9 (Low): fixed.** Two stale comments.
- **R10 (Low), accepted:** the guest-test-only usercopy in `activation/test_support.rs` still uses user addresses. It is in no product, and under SMAP it would fault loudly, not silently.

### 5.3 The RAM-sized role table (Deepwyrm `e6a07c3`, review fix `aae63fc`)

Designed below, approved by Mike (2026-11-12); §5.3a records what was built.

The table is more than one array. Three things the plan did not list scale with it:

1. **Hot linear scans.** `table_identity` runs three times on every user page walk, which means on every usercopy and every return to user. It, `next_slot` and the lookups by physical address scan every slot.
   - Design: a free-slot stack, and a per-frame index over the direct-mapped ranges (one `u32` slot number per 4 KiB page, 0.1% of RAM).
   - Roles outside allocator RAM (image, modules, device MMIO) are few, and keep a bounded list.
2. **Slot-indexed stack arrays.** The empty-hierarchy proof (`observed`, `levels`) and process teardown (`disconnects`) keep arrays sized by role capacity on the stack. At 4096 roles that is about 100 KiB already.
   - Design: the proof marks slots with an epoch stored in the table, and keeps a per-owner table count, so finishing needs no full scan.
   - Teardown disconnects the root's 256 low-half entries atomically, then reclaims the subtree bottom-up by walking it again. The hardware can no longer reach it, so it needs no journal.
3. **Growth.** The manager starts with today's static capacity, then, right after activation, re-homes its slots, free list and index into one run carved from RAM through the direct map. Slot numbers and generations are kept, so issued identities stay valid. Size: one slot per 2 MiB of allocator RAM plus 4096, and the free list by `free_range_bound`.

Teardown (item 2) changes object and address-space finalization, so it needs the independent review this plan already requires of M2.

### 5.3a As built

- **Growth** (`memory/growable.rs`, `FrameRoleManager::grown_layout`/`adopt_storage`, `ActiveDeepPaging::grow_frame_roles`, called in `lib.rs` right after activation): the slots, the free-slot stack, the start index and the allocator's free list move into one run allocated first-fit and reached through the direct map. Slots: the 4096 boot slots plus one per 2 MiB of allocator RAM; the dev-boot guest (2 GiB) logs `[DW0][INFO][memory] frame-role slots=5079`. The free list is `free_range_bound(initial ranges, 0, slots)`, and at least one entry longer than the boot list. Slot numbers and generations are kept. The run takes the permanent `RoleTableStorage` role, which no API frees.
- **Slots and lookups:** a slot comes off the free-slot stack; a slot whose generation is spent is retired, not reused. The start index holds, for each allocator page, one plus the slot of the dynamic role starting there; `table_identity` reads it (it scans the boot table only before growth).
- **Proof and teardown:** each committed PML4 counts the committed tables below it (`publish_staged_table` adds, `reclaim_preflighted_table` subtracts; the count is per root, which is per owner because an owner has one PML4). The proof marks observed slots with an epoch, and finishes only when the observed count equals the root's count and no role changed since it began (a role version). Teardown clears only the root's 256 low-half entries in one batch, then, after the H0 barrier, walks the disconnected tables again and reclaims each after its children. Freed tables keep their entries; every consumer of a fresh allocation zeroes or writes it first (`FrameRoleKind::AllocatedUninitialized`).
- **Deviation:** roles outside allocator RAM (kernel image, transition tables, modules, BARs) have no separate bounded list. Their lookups (`validate_external_pages`, `validate_kernel_image_page`, `owns_any`) still scan every slot, but run only at boot. The duplicate-root check on PML4 creation also still scans (review R4).
- **Validation:** kernel host tests (1156, five new for growth, refusals, slot retirement, the grown free list and proof invalidation, one for D1), fmt and clippy. dev-boot `--check --sdk` with Wyrmroot `d5ac3af`: 11 of 12 runs passed at 35–37 s, against 63 s before; the scans this removes ran on every user page walk, which is the likely cause of the 41 s/63 s spread seen before. One run (on `e6a07c3`) hung after the shell exited: QEMU did not exit in the check's 180 s, and COM1 shows no retirement or panic record after the boot lines. Its cause is not found; it has not recurred in 11 runs.
- **Independent review:** Claude Opus 5.5, default effort, 2026-11-12, Deepwyrm `e6a07c3` against `31d352d`. No Critical or High. D1 (Medium: below about 780 MiB of allocator RAM growth was refused and boot panicked, since the free-list bound is shorter than the 4503-entry boot list) fixed in `aae63fc` with a production-shaped test that fails without it. R2 (freed tables keep stale entries) taken as documentation. Accepted, Low: R1 (the run is one contiguous first-fit allocation, 64 MiB of index at 64 GiB; a map too fragmented for it panics at boot), R3 (a second proof on the same root between finish and reclaim panics; the only caller holds the manager exclusively throughout), R4 (the remaining O(slots) scans above), R5 (`start_position` scans the initial ranges per lookup, at most about 400). Open question from the review, not new in this change: the proof does not check that no other owner's tables point into this owner's hierarchy.


## 6. M3 design (2026-11-12)

Read for this design: Deepwyrm `ebfc46b` (`memory/object.rs`, `memory/object/lease.rs`, `memory/address_region*.rs`, `memory/frame_roles*.rs`, `arch/x86_64/mm/journal{.rs,/publisher.rs}`, `arch/x86_64/mm/activation/{user_access.rs,primordial.rs}`, `boot/primordial/construction/authority.rs`, `device/dma{.rs,/live.rs}`, `device/pci.rs`, `syscall/adapters{.rs,/address_region.rs}`, `object/finalizer.rs`) and `DW0_D0_OBJECT_HANDLE_CONTRACT.md` §5.

### 6.1 What assumes one run today

- `object_range()` (object.rs) computes `physical_start = record.physical_start + offset` for every map, protect and unmap rebuild, and for `dma_physical_range`. `ObjectRecord.physical_start` duplicates the grant's start.
- The publisher: `validate_mapping_batch` checks a whole mapping against one role record, and `page_descriptor` computes `physical_start + offset`. `publish_pages` compares only the first page of a run between the old and new mappings and skips the run when they match, which is sound only if both are linear.
- `allocate_zeroed_backing` (user_access.rs) and its boot twin `LivePlatform::allocate` (primordial.rs) take one run; `write_backing` (boot ELF segments, stack, bootfs up to 32 MiB) writes linearly from the start.
- `dma_map` resolves one physical start; `DmaDomains::map` already maps page by page onto a contiguous IOVA range.
- Not affected: usercopy translates through the page tables and the direct map, never through object backing; futex keys use object offsets; the journal's per-leaf `authorize_leaf` and publish recheck already work per page. DeviceMmio (one BAR) and ImmutableBootModule (no production caller) stay single-run.

### 6.2 Where the run list lives: the frame-role manager

The publisher holds only `&mut FrameRoleManager` while the object authority is held by the prepared replace for the whole call, and `Mapping` is copied into each of a job's 10 region slots. So a mapping cannot carry a list of runs, and the publisher cannot ask the object authority. The role manager can: every run is already its own role slot.

- An allocator-owned object backing is a **chain of runs**. Each run is one role slot with record `ObjectBacking { head, object_offset, next }`: the head run's identity names the backing, `object_offset` is where the run starts in the object, `next` is the following run's slot and generation (or none). The head is the run at offset 0.
- `ObjectBackingGrant` stays the one move-only typed token D0 §5 requires: the head identity, the total length and the run count. Cancelling it walks the chain and frees every run whole, so M1's invariant (each run holds one slot for life and is freed whole) and the free-list bound still hold.
- A chain has no run limit (Mike, 2026-11-12: a request fails only when RAM is actually exhausted, §6.7). A lookup is bounded by the object's page count, since every run is at least one page.
- `MemoryObjectRange` keeps the head identity and the object offset and drops `physical_start`; `ObjectRecord.physical_start` goes. Resolution is the role manager's: `resolve_object_page(head, offset) → (run identity, physical)`, walking the chain. A sequential walk over a mapping keeps its place in the chain, so a whole mapping costs one chain walk.

### 6.3 Allocation: largest first

`allocate_scattered(pages)` takes runs of `min(remaining, largest free run)` until the request is met, failing (and freeing what it took) only when memory runs out. The physical allocator gains a largest-free-run query. When memory is not fragmented this is one run, exactly as today. Zeroing goes through the direct map run by run. The user path and the boot path share one function instead of today's two copies.

### 6.4 Consumers

- **Publisher:** `validate_mapping_batch` validates a mapping as the runs that cover `[offset, offset + len)`, each against its own record. `page_descriptor` resolves through the chain. The skip-a-run check compares the backing head and object offset instead of the first page's physical address: two mappings of the same object at the same offset map the same frames page by page, linear or not.
- **Boot writes:** `write_backing` writes page by page through `resolve_object_page`.
- **DMA:** `dma_physical_range` returns the validated range; the carrier resolves it page by page through the role manager and `DmaDomains::map` takes the page list (or a resolver) instead of one start, keeping the contiguous IOVA. A DMA range may cross runs.
- **Finalization:** `complete_memory_finalization` and the two boot rollback paths cancel the whole chain through the grant.

### 6.5 Steps

1. Role manager: chain records, `allocate_scattered`, `resolve_object_page`, range validation over a chain, whole-chain cancel; host tests including fragmentation (a request larger than the largest hole succeeds) and rollback. (The 64-run limit test went with the limit, §6.7.)
2. Object authority and ranges: drop `physical_start` from records and ranges.
3. Publisher: per-page resolution, chain validation, the skip check.
4. Allocation users: `allocate_zeroed_backing`, the boot allocator and `write_backing`.
5. DMA.
6. Independent security review (CLAUDE.md §1: object finalization and the physical-access boundary change), then `dev-boot --check --sdk`.

Each step keeps the tree building and its tests passing; until step 4 every backing is one run, so behavior does not change before it.

### 6.6 Open choices (defaults taken unless Mike says otherwise)

- ~~`MAX_BACKING_RUNS` = 64~~: dropped, see §6.7.
- No minimum run size: a fragmented request may use 4 KiB runs. 2 MiB user pages (later stage) will want 2 MiB-aligned runs and can add a preference then.

### 6.7 Allocation fails only at real exhaustion (Mike, 2026-11-12)

Mike: any number of programs should run as long as together they do not ask for more RAM than exists; an OOM killer may come later. Two parts of the design above broke that, and change:

- **No run limit per object.** A 64-run cap would fail a fragmented request with RAM still free. Lookup cost grows with the run count instead; sequential walks (publisher, zeroing, boot writes, DMA) keep their place in the chain, so they stay linear in pages.
- **One role slot per allocator page** instead of one per 2 MiB. Every run takes one slot and holds at least one page, so slots cannot run out before pages do; the free-list bound (M1) follows the slot count. This costs one `RoleSlot` per 4 KiB of RAM, so `RoleSlot` is kept small. The grown-table change lands with M3 step 1.
- **Not in M3:** other fixed per-kernel limits that could stop a new program while RAM is free (object, handle, task tables) need their own survey, and an OOM killer is policy: the kernel would supply mechanism (per-job memory accounting, a low-memory signal, job termination already exists) and Wyrmroot would choose the victim (CLAUDE.md §6).

### 6.8 Later: fragmentation that stays fast (Mike, 2026-11-12; not M3)

Mike: fragmented memory must not make the kernel slow; this and the OOM killer come after M3. Three places get slow as fragmentation grows, and each has a fix that keeps M3's interfaces (`resolve_object_page` and the in-order segment walk), so M3 does not need redoing:

1. **Page lookup in an object** (a chain walk, linear in runs). Once a backing exceeds a small run count (about 16), it gets a **per-object index**: a 512-way radix tree keyed by object page, shaped like a page table, whose leaves name the run and physical page. Lookup is at most 4 steps however fragmented the object is. Index nodes are allocator pages under their own role, owned by the backing and freed with it, about one node per 2 MiB of object. Short chains keep the plain walk.
2. **The physical allocator** (first-fit over a sorted free list, and the largest-run query, both linear in free ranges). Replace it with a **buddy allocator**: power-of-two blocks in per-order free lists with a bitmap, so allocation, freeing, merging and the largest-free-block query are each O(log memory). The M1 free-list bound goes away with it. Scattered allocation then takes the largest available blocks.
3. **Fragmentation itself.** Buddy merging keeps fragmentation low. Where it does not, **compaction** moves object pages to make room: copy, republish the mappings through the journal, and shoot down stale TLB entries. Pages pinned for DMA or by an in-flight operation are not moved. It runs when a large request fails, before the OOM path.

4. **The role table's size** (M3 review R1). M3 gives every allocator page a role slot, about 104 bytes per 4 KiB page (2.5% of RAM) in one contiguous run carved at boot. With the buddy allocator, shrink `RoleSlot` (move the fields only page tables use out of it) to roughly halve that, and carve the table from the largest buddy blocks rather than one run, so a fragmented boot map cannot stop the boot.

Order: the buddy allocator first, since it also speeds up today's single-run allocation, then the object index, then compaction; the role-table work goes with the buddy allocator. The OOM killer (§6.7) comes after compaction, so it only runs when memory is really full, not merely fragmented.

### 6.9 M3 as built (2026-11-12)

Deepwyrm `502ad10` (step 1), `18b1622` (steps 2, 3 and 5 together: the publisher and DMA were the users of the removed physical start), `c4ba18e` (step 4), review fixes `7f1b688` and the commit recording this section.

- **Chains** (`memory/frame_roles/chain.rs`): role variants `BackingAllocated(ChainLink)` and `ObjectBacking(ChainLink)`, a link being head, object page and next run. Every walk checks each run's role, head and starting page, so stale, foreign and cyclic links fail. `allocate_backing` takes the largest free run first; `allocate_zeroed_backing` is the one path for the boot and user allocators and frees every run if a page fails to zero. Boot modules and BARs are one-run chains.
- **Lookup:** `object_segments` validates a range once; `BackingCursor` with `resolve_at` keeps a place in the chain, so the publisher (one cursor per side), journal leaf authorization, DMA and boot writes cost pages plus runs. A cursor grants nothing: each step revalidates against the head, and a stale place restarts there.
- **Consumers:** object records and ranges carry no physical start. The publisher's protect-in-place and skip checks compare backing and object offset. DMA resolves each page under P, taken before the DMA lock, onto one contiguous IOVA range.
- **Slots:** one per allocator page (`GROWN_SLOT_PAGES` = 1), so slots run out only with pages. `RoleSlot` is 80 bytes; with the start index, free-slot stack and free list the grown table costs about 104 bytes per 4 KiB page, about 2.5% of RAM, in one contiguous run carved right after activation (review R1).
- **Validation (development tier):** 1172 kernel host tests and clippy pass; the production kernel and the `memory-mapping` selector compile for `x86_64-unknown-none`; one `dev-boot --check --sdk` passed at `c4ba18e` and again at `7f1b688`.

### 6.9a Security review of M3

**Reviewer:** Claude Opus 5.5 (low effort), 2026-11-12, at Deepwyrm `c4ba18e` (base `37c37ae`), then the fix at `7f1b688` (base `c4ba18e`). Method: code reading plus host unit tests; no guest runs. No Critical or High defect; no way found for a mapping, DMA mapping or boot write to reach a frame the object does not own, no double or partial free, and no panic userspace can reach. The P → `LIVE_DMA` order was checked: no `LIVE_DMA` section takes P.

- **D1 (Medium, confirmed): fixed** (`7f1b688`). Every page was resolved from the chain head, twice, so a publish, DMA map or boot write cost pages × runs, contrary to §6.2 and §6.7. The cursor makes in-order walks linear; the re-review found no defect in it and confirmed the cost. Its one Low test gap (a cursor aimed at another live backing's run) is closed by a test in the commit recording this section.
- **R1 (Low/Medium), deferred to §6.8 (Mike, 2026-11-13):** the grown table is about 2.5% of RAM in one contiguous run, and boot stops if no such run exists. Shrinking `RoleSlot` (fields only page tables use) would roughly halve it; that is §6.8 item 4.
- **R2 (Low), accepted:** whole-table scans (`owns_any`, external imports, `check_invariants`) are now linear in pages; every caller is at boot or in tests.
- **R3 (Low): fixed** (`7f1b688`). A run being allocated reports `FrameRoleKind::BackingAllocated`, not `AllocatedUninitialized`.
- **R4 (Low), deferred to §6.8:** allocation costs runs × free ranges (the allocator's linear scans).

## 7. M4 as built (2026-11-13)

Deepwyrm `321571d`, with review fixes in `35daf2e`; both pass `dev-boot --check --sdk`. Committed unsigned (Mike, 2026-11-13); re-sign before any push.

- **Batches.** `X86AddressSpacePublisher::publish_pages` publishes a change in address order, one journal at a time. A batch ends before a page that might not fit (`has_room_for_page`: every page stages exactly four entries and one invalidation) or that needs a table the pool has run out of. A batch may start mid-stretch: two linear mappings that agree at one page agree on the whole stretch.
- **Tables.** Between batches the pool is refilled to what the caller gave it, through `AtomicPageTableTarget::zero_table_frame`. The map syscall sizes its pool for one 16 MiB batch.
- **Pins.** Once a change needs a second batch, the whole changed span is closed to new user pins (`begin_mutation_span`, held by `TrackedActiveTarget`) until the call ends.
- **Failure.** If a later batch or a refill fails, the published batches are undone by publishing the reverse change, which only rewrites leaves under tables left in place, so it needs no candidates. The call returns the error with the mappings unchanged; the tables built stay with the root until teardown. `failed_after_publishing` makes the coherency publisher shoot the span down anyway.
- **Not yet:** the global locks T and P are still held for the whole call (M4b).
- **Not exercised in a guest:** no guest program maps more than 16 MiB while a job's budget is 16 MiB (L1, M5). The host tests (`journal/batch_tests.rs`) cover batching, refills and undoing a map, an unmap and a protect.

### 7.1 Security review of M4

**Reviewer:** Claude Opus 5.5 (default effort), 2026-11-13, at Deepwyrm `321571d` (base `e2bbd41`). Method: code reading plus host unit tests. No Critical or High defect. Batch cuts, mid-stretch starts, the room bound, the undo's independence from candidates, the pin span and candidate accounting were checked and found sound, and a failed call's shootdown still precedes the release of its leases.

- **D1 (Medium, confirmed): fixed by M4b (§7.2; Mike's choice of design, 2026-11-13).** One call now holds T and P for time that grows with the size userspace asks for (tens of milliseconds per 16 MiB, twice on failure), contrary to §2's M4 row. Object creation already zeroes its backing under P alone, so M4b bounds both: the locks are released between batches, and creation zeroes in chunks.
- **R1 (Low): fixed** (`35daf2e`). A call refused on identity could report a stale undone-batches flag; `publish_replace` now clears it first.
- **R2 (Low), open:** teardown of a mapping over 16 MiB holds the pin span over the whole mapping; a pin overlapping it panics, as a pin overlapping one batch did before.
- **R3 (Low), accepted:** a racing usercopy pin in the same address space now sees `Conflict` for the whole call, not one batch.
- **R4 (Low), accepted:** tables built by undone batches stay until teardown, uncharged, as after a map and unmap.
- **Test gaps:** G2 and G3 (undoing an unmap and a protect, a failed refill) are closed in `35daf2e`. Open: G1, `TrackedActiveTarget`'s span on the host (it wraps the live scratch target); G4, a batch starting mid-run of a multi-run backing; G5, a bound on lock-hold cost, which M4b addresses.

### 7.2 M4b as built (2026-11-13)

Deepwyrm `0e02d55` (calls in steps), `3017325` (creation zeroed in steps), review fixes `72bbcfb`; each passes `dev-boot --check --sdk`. Committed unsigned.

Mike chose (2026-11-13) to run a large call as a chain of ordinary calls rather than reserve an in-flight range: S cannot be held across a release of T and P (lock order T, P, S), and a lease held across holds would turn ProcessExit into `BAD_STATE`.

- **Steps.** An `AddressRegionMap`, `Unmap` or `Protect` larger than 16 MiB (one journal batch) is a chain of complete family-G transactions of at most 16 MiB, each through its own holds and shootdown, with a safe point between them (`syscall/region_steps.rs` plans the chain; `handle_address_region_mutation` runs it). A call of 16 MiB or less, or a misaligned one, runs exactly as before.
- **Placement.** The first step of an allocator-placed map finds room for the whole map (`map_anywhere_with_room`); later steps are FIXED after it.
- **Merging.** Pieces of one object that continue each other in address, object offset, captured authority (object and ceiling) and protection merge in the model (`push_spec`), so a chain leaves the slots and leases one call would. A merging map gives its authorization pin to the merged lease; the displaced pin is released as surplus. This applies to every map, unmap and protect.
- **Before the first step** an unmap or protect checks its whole range (rights, inside the region, wholly mapped) and snapshots the protections over it; a failure is refused with one call's status before any change.
- **Failure.** A failed map step unmaps the steps made; a failed protect step restores the snapshot. The undo is best effort: an undo step that fails is skipped. A failed unmap step is retried four times, each after a safe point, then the call returns the error with the steps made left unmapped; after the whole-range check only a transient pin or a concurrent change can fail one.
- **Creation.** `MemoryObjectCreate` allocates its backing under P, zeroes it 16 MiB at a time with P taken per step, and makes it the object's backing under P (`zero_backing_in_steps`). The frames are reachable only through the `BackingAllocation` in the facade frame.
- **Semantics that changed (§2's M4 row said all-or-nothing):** other threads can see a call's intermediate state; a caller stopped between steps leaves the steps it made, and an allocator-placed map's address is then never returned; an unmap can end partial as above. Mike accepted these with the design.
- **Not exercised in a guest** until M5 raises the job budget past 16 MiB; the host tests cover the plan, merging, the whole-range check and zeroing in parts.

### 7.3 Security review of M4b

**Reviewer:** Claude Opus 5.5 (default effort), 2026-11-13, at Deepwyrm `0e02d55` and `3017325` (base `aa0b569`). Method: code reading plus host unit tests. No Critical or High defect. Phase revalidation across steps, a caller stopped between steps, pin and lease accounting with merging, what may merge, protect's undo (rechecked for ceiling and W^X), FIXED placement after the first step, and creation's frames between zeroing steps were checked and found sound.

- **D1 (Medium): fixed** (`72bbcfb`). An unmap in steps over a gap, or past the region's end, unmapped the steps before it; the whole range is now checked first.
- **D2 (Low): fixed** by this section (the code cited it before it existed).
- **D3 (Low): fixed** (`72bbcfb`). A full region again reports `Capacity` before `Overlap` for a piece that merges with nothing.
- **R1 (Low), accepted:** each step resolves its handles again, so a handle closed and reused between steps retargets later steps or the undo. It needs MODIFY on the region, so nothing gains authority.
- **R2 (Low), open:** one step's hold still grows with the backing's run count (`chain_totals` per mapping, zeroing from the chain's head); §6.8's object index addresses it.
- **R3 (Low), open:** a call in steps passes safe points but never yields the CPU; creation's zeroing has no safe point, its time bounded by the quota.
- **R4 (Low), accepted:** a protect in steps can refuse a W+X alias that one call would have avoided, by creating it mid-chain. Stricter, not a bypass.
- **R5 (Low), accepted:** pieces left by a stopped caller or a failed undo keep their leases until region teardown.
- **R6 (Low), open:** §7.1 R2's window widens, since a map's output pin lives for the whole chain.
- **R7 (Low), open:** concurrent creates can still allocate past the quota before admission, as before.
- **Test gaps, open:** the facade loop (stop between steps, a published inner step, the output) and the snapshot capture are live-only; no test finalizes an object after a merge; no test of a zeroing step failing mid-allocation.


## 8. M6 design: allocate on first touch (2026-11-13)

Sources: this plan's §2, §6.8 and §7, `DW0_D0_OBJECT_HANDLE_CONTRACT.md` §5–§7, `DW0_H0_SMP_CONCURRENCY_CONTRACT.md` §12, `DW1_B0_TIMER_RETURN_PREEMPTION_DESIGN.md` (the returning-entry precedent), the cross-personality doctrine §8 and §13, [`DIAGNOSTIC_CAUSE_CARRIAGE_CONTRACT.md`](../../docs/contracts/DIAGNOSTIC_CAUSE_CARRIAGE_CONTRACT.md), and Deepwyrm code at `861ff86`. This text is the design as revised after two review rounds (§8.9).

### 8.1 Decisions (Mike, 2026-11-13)

1. **An object create flag**, not a map flag. Whether a page has a frame yet is a property of the object's backing, and every map of the object behaves the same.
2. **The §6.8 per-object radix index, built now,** for objects with the flag. Eager objects keep their chains.
3. **Kernel touches fill pages in.** A syscall copy, an address wait and `dma_map` give a missing page a frame first.
4. **The creator pays, and a commit call gives receivers a guarantee.**
   - Every frame an on-demand object gains (its pages and its index nodes) is charged to the object's own registry slot, under the tag it was created with, whoever touched it.
   - A new `memory_object_commit` fills in a range up front. When it cannot, it returns a status rather than killing anyone.
   - A process that receives an on-demand object and needs its touches to be safe commits the range on receipt, or refuses the object. Object info reports the flag.
   - The first round chose "the toucher pays". The second round showed it does not protect the receiver (§8.9 N2), and that it needs an account table that dead groups can fill (N4), so Mike chose this instead.
5. **Everything a touch allocates is charged.** The page and index nodes go to the object. Page tables built by a fault or a fill-in go to the faulting Process's own registry slot, under the Process's tag. Page tables built by an eager map stay uncharged; they are at most 1/512 of the charged backing.

Admission (doctrine §13): serving a page fault is a privileged VM state transition that userspace cannot compose. Deepwyrm has no user exception delivery, and a commit syscall alone would leave every touch racing a fault that kills the process. The operation is native and personality-blind. `memory_object_commit` passes on its own: only the kernel can give an object frames, and it is the one recoverable way to learn that it cannot. Reservation and commit modes as a mapping property, a shared zero page and decommit stay out of the kernel.

### 8.2 ABI

- **The create flag.**
  - `DW_MEMORY_OBJECT_CREATE_FLAG_ON_DEMAND = 0x1` is the first create flag, and the supported mask becomes 0x1.
  - Every page reads as zero until it is written, as today.
  - Creation charges one `MEMORY_OBJECT` and one page, the index root.
  - `byte_len` is bounded by the index's four levels, 2^36 pages.
- **Object info reports the flag.**
- **`memory_object_commit(memory_object, offset, byte_len)`** needs `MAP` on the object, the right a holder needs to map and touch it anyway.
  - It gives every page of the range a frame, charged as a touch is. It works in steps of at most 16 MiB, releasing the locks between steps.
  - It returns `SUCCESS`, `NO_RESOURCES` (quota) or `NO_MEMORY` (frames).
  - Pages committed before a failure stay committed.
  - On an eager object it succeeds and changes nothing. Ranges are checked as for a map.
- **Unservable faults.** A user fault on an on-demand page that cannot be served terminates the process with `DW_TERMINATION_RESOURCE_POLICY`, a constant that exists and is unused today.
  - The record carries the page-fault exception type, the fault address, and the `#PF` error code in its detail, as every page-fault record does.
  - Quota and frame exhaustion share the reason, because the supervisor's recovery is the same. Cause-carriage §3.1 permits that collapse.
  - Every other fault ends exactly as today, with a byte-identical record.
- **Fill-in failures.** Syscall copies and address waits that cannot fill in a page return `NO_RESOURCES` or `NO_MEMORY`, and so does `dma_map`. An address outside any on-demand mapping stays `BAD_ADDRESS`.
- **Wyrmroot repins** (CLAUDE.md §7), since the schema change alters the ABI fingerprint.

### 8.3 Backing: the per-object index

- **Shape.** An on-demand backing is a 512-way radix tree keyed by object page, sized at creation to the object's page count, at most four levels. The root and interior nodes are allocator pages with new roles: `IndexRoot { pages, levels }` and `IndexNode { owner, place }`.
- **Entries.** An entry holds the raw role identity of a child node, or of a committed page with role `ObjectPage { owner, object_page }`. Zero is the empty entry. Role identities are never zero, so an empty entry cannot decode to a frame.
- **Checked walks.** Every step checks the entry's role against the root (`owner`), its level and its place. A stale, foreign or misplaced entry fails, as chain walks do.
- **Node access.** The manager reads and writes node pages only through a narrow access trait: the direct map in the kernel, and a model in host tests.
- **Adding pages and nodes.** They are added only under P. A frame is zeroed before any entry names it. A commit takes every frame it needs before linking any of them, so it either links all of them or changes nothing.
- **The grant** names the root, with kind `OnDemand`. Release walks and checks the whole tree, then frees every page and node.
- **Resolution.** The resolution interface (`resolve_at`, `object_segments` and the cursor) gains a third answer: *absent*, for a page inside the object that has no frame. Only an on-demand backing gives it. Eager backings are unchanged.

### 8.4 Charging

- **Usage stays derived from live registry slots** (`task/quota.rs`, `object/charge.rs`). Nothing is counted up and down outside a slot.
  - An on-demand object's slot weight (`set_charge_pages`) is its committed pages plus its index nodes, root included. It is raised in the same T+P hold that commits the frames.
  - A Process's slot weight is the page tables that faults and fill-ins built in its root.
  - Both weights disappear with their slot, as every charge does today.
- **Admission.**
  1. Under T+P, walk the index and the page tables to count the frames the touch needs: the page, any missing index nodes, and, for a fault or copy fill-in, any missing tables.
  2. Admit the object's share against the object's tag, and the tables against the Process's tag, both with `admit_quota`.
  3. Take the frames, commit, and raise both weights.

  All three steps run in one hold, with no window between them.
- **A creator outside every limit** has an empty tag and is unlimited, as today. A tag with more than four limited ancestors was already refused at creation.

### 8.5 Serving a user page fault

**Entry**
- Every CPL3 `#PF` takes a new returning entry.
  - It does `swapgs`; user GS base is always zero.
  - It copies the interrupted frame, minus the vector and error words, onto `gs:CURRENT_STACK_TOP` in the timer entry's return-frame layout.
  - It calls a gate with the CR2 and error code captured at entry.
- The gate decides in Rust whether the fault can be served. It hands every fault it does not serve to today's terminal path, with the same record. Every other CPL3 exception, and every kernel-origin one, is unchanged.

**The gate**
1. Check the error code: P=0, U=1, and RSVD, PK, SS and SGX clear. CR2 must be a canonical lower-half address. If any check fails, the fault is terminal.
2. Poll Stop. Take T and recheck the thread binding, as `authorize_timer_return` does.
3. Under T, then P, find the mapping containing CR2 in the process's root region. Its object must be on demand, and the access the error code names (read, write or fetch; NXE is always on) must be within the mapping's protection.
4. Admit and commit as in §8.4. A page already committed, by any touch in any address space, skips the commit.
5. Publish the one leaf through a dedicated one-leaf operation. It is valid only when the old entry is zero, so it needs no shootdown and no pin span.
   - It asserts the old entry is zero. A present entry or a pin conflict is a kernel invariant failure, not a quota failure.
   - A pin over an absent page cannot exist: a failed preflight drops it under the same hold.
6. Drop the locks and join the ordinary pre-IRET path: Stop, preemption and frame validation. A fault is therefore also a preemption point.

**When the gate cannot serve the fault**
- A lookup or protection mismatch, including a mapping removed or protected before T was taken, gives today's terminal record.
- A charge or frame failure gives `RESOURCE_POLICY`.
- A leaf already present with the right protection was a spurious fault on another CPU: return.
- Loop guard, as defence in depth: a thread that faults again with the same RIP, CR2 and error code, after a gate pass that committed nothing, published nothing and found the same mapping, is terminal. *(Replaced as built: §8.10.)*

**Return validation stays read-only.** It accepts a missing entry at any page-table level when the model maps an on-demand page there with the needed protection. The return then raises the fault, and the gate serves it.

**No shootdown.** Not present to present needs none. x86 caches neither a not-present leaf nor a not-present upper-level entry, and new tables are built from zeroed candidates.

### 8.6 Consumers of absent pages, and kernel touches

- **Each address space's leaves are its own.** A committed page may be present in one address space's tables and absent in another's.
  - When the publisher unmaps or protects a page that is committed in the object, it accepts a not-present leaf and skips it. A present leaf must still map exactly the resolved frame. A page absent in the object publishes nothing.
  - The same rules hold in teardown (`unmap_inactive_userspace`) and every undo path. Each gets a test with two mappings of one object and with two processes sharing one.
  - Calls over 16 MiB stay stepwise, as M4b made them.
- **The journal** authorizes and rechecks a leaf only for a committed page, as today.
- **Syscall copies and address waits.** No copy runs under T, and none may (H0 §12.8). The guard-free types enforce this. So fill-in is its own phase, before the copy:
  - A syscall that copies user memory, or pins a user word to wait or wake on, first fills in its declared user ranges under T+P. Every such syscall takes its ranges and lengths as top-level arguments.
  - Each page is committed and charged as in §8.4, and **its leaf is published in the caller's address space** through the same one-leaf operation. The copy finds frames by walking the page tables, so a commit without a publish would still fail.
  - The fill-in runs in steps of at most 16 MiB, releasing T and P between steps.
  - Then the syscall pins and preflights as today, pinning first. A page found absent there (raced by an unmap or remap) fails the copy cleanly.
  - A whole output buffer is filled in even if the syscall then writes only part of it. Pages filled in stay committed if the copy fails.
- **`dma_map`** commits its range through `memory_object_commit`'s steps before mapping it into the IOMMU. It resolves frames through the object, so it needs no publish. Pages stay committed after `dma_unmap`.
- **The flag is refused** on device MMIO, boot-module and uncached objects. Boot objects (images, stacks, blobs) stay eager.

### 8.7 Steps

1. **The index.** In `frame_roles`: the roles, the access trait, root allocation, the commit cost and the commit, lookup with absent, release, and invariant checks. Host tests.
2. **Object, ABI and consumers.**
   - The create flag, object info, `memory_object_commit`, the schema and generated ABI, and the object kind.
   - Creation, slot weights and admission, and finalization.
   - The publisher and journal changes for leaves that differ by address space, with alias and shared-object tests.
   - `dma_map` commits first.
   - The Wyrmroot repin.
3. **The fault gate.** The returning `#PF` entry, the gate, the one-leaf publish, return validation that accepts absent pages, the termination record, the Process slot's table weight, and the loop guard.
4. **Kernel touches.** The fill-in phase for syscall copies and address waits.
5. **A guest test** at the development tier:
   - touch a large on-demand object sparsely;
   - read untouched pages as zero;
   - commit a range and run out of quota with a status;
   - pass an object to another process;
   - run out of quota on a touch and observe `RESOURCE_POLICY`.
6. **The independent security review** (CLAUDE.md §1) of the whole stage.

### 8.8 Not in M6

Decommit (giving pages back), a shared zero page for read-only touches, fault-around (committing neighbours), 2 MiB pages, swap, and the OOM killer (§6.7).

### 8.9 Design reviews

**Reviewer:** Claude Opus 5.5 (low effort), 2026-11-13. Round 1 at Deepwyrm `cd55b22` and round 2 at `eab597b`. Both rounds read code only. This section's text already includes each fix.

**Round 1** found two High and four Medium defects:
- **D1 (High): fixed by §8.6.** The design treated "the object page has no frame" as "this address space has no leaf". Unmapping a second alias that was never touched would fail, and process exit would then panic the kernel.
- **D2 (High): fixed by §8.6.** Pages were filled in during a copy, under locks no copy may hold. Fill-in is now its own phase.
- **D3 (High): fixed by §8.1 item 4.** A giver could kill a receiver on its first write by exhausting its own quota. Receivers now commit on receipt or refuse the object.
- **D4 (Medium): fixed by §8.4.** Uncharged index nodes and page tables let sparse touches hold several pages for each one charged.
- **D5 (Medium): fixed by §8.6.** `dma_map` filled in its whole range in one lock hold.
- **D6 (Medium): fixed by §8.5.** Filling pages in during return validation hid the cause and mutated state in a read-only path.
- **D7, D8, D9 (Low): fixed** by §8.2's statuses and record, §8.5's checks, and §8.6's wording.

**Round 2** found the round-1 fixes sound except D2 and D3:
- **N1 (High): fixed by §8.6.** Fill-in without a publish leaves the leaf absent, so every copy into an untouched page would still fail.
- **N2 (High): fixed by §8.1 item 4.** Charging the toucher let a giver grow a receiver's charge for as long as it kept the object alive.
- **N3 and N4 (Medium): fixed by §8.4,** which needs no accounts. One account per root mixed tags as limits changed, and dead groups' accounts could fill the account table.
- **N5 (Low–Medium): fixed by §8.6.** Address waits are filled in too.
- **N6 (Low): fixed by §8.5's loop guard.**

**Accepted (Mike, 2026-11-13).** A receiver that maps an on-demand object without committing it can be killed when the creator's quota runs out, and the commit call is its defence.

**Open:**
- Every first touch takes the global T. A group's usage scan is linear in objects, so touching 1 GiB takes about 262,000 holds of T.
- Global frame exhaustion still kills whichever process touches next. That is overcommit, as §2's M6 row decided. The OOM killer (§6.7) comes later.

### 8.10 M6 as built (2026-11-13)

Deepwyrm `bc0b6cf` (index), `915b58a` (ABI, creation, commit, publisher), `829d7f1` (fault gate), `9939167` (fill-in), `1b689c9` (wrapper), review fixes `9dc2d21` and `40c0f23`; Wyrmroot `7a4f2a0` (pin of `915b58a` with the info-record consumer), `cbd55fa` and `dfb06aa` (probes). Every step passed `dev-boot --check --sdk`; the last run was Deepwyrm `40c0f23` with Wyrmroot `dfb06aa`. Wyrmroot pins `1b689c9`, whose ABI `9dc2d21` leaves unchanged. Committed unsigned; re-sign before any push. `f05ef16` repaired the kernel's test binaries first (§9's pinned, no-fail-fast run) and deleted seven source-text tests.

- **Index.** `frame_roles/index.rs`: a 512-way radix index of at most four levels (`IndexRoot`, `IndexNode`, `ObjectPage` roles). Frames for a commit are all taken and zeroed through the direct map before any is linked, so a commit is all or nothing. Eager objects keep their chains.
- **ABI.** `DW_MEMORY_OBJECT_CREATE_FLAG_ON_DEMAND`; `memory_object_commit` (0x00020002, phase DW2-M, needs MAP; 2 MiB per step since `40c0f23`); the info record's `flags`.
- **Publisher.** Each address space's leaves are its own: an absent leaf is skipped on unmap and protect, a map publishes none for an on-demand page, and `publish_touched_leaf` publishes one where the entry is zero.
- **Fault gate.** The vector-14 stub sends CPL3 faults to `dw_x86_64_user_page_fault_gate` on the thread's stack. Only not-present user faults below the canonical hole are served. Page and tables are admitted together (§8.4), then committed and published in one hold of T and P. Any other fault ends with the record the terminal path built before. A quota or frame failure ends the process with `RESOURCE_POLICY`.
- **Loop guard replaced** (review M6-3): a leaf already present counts as served only when it is exactly the leaf a publish would write (accessed and dirty ignored). Since only not-present faults are served, the retry then succeeds, and any other leaf ends the fault; so no per-CPU guard is needed.
- **Fill-in.** Before a syscall's handler, the on-demand pages under its buffers (`NativeSyscallRequest::user_buffers`, each capped at what the syscall copies) are served as touches. A `dma_map` range is committed first, only when `dma_map`'s resource checks would pass, with MAP added to its rights. Nothing runs while no on-demand object is live.
- **Guest proof.** `bin/hello on-demand` maps 64 MiB (four times the job's budget), touches it, reads untouched pages as zero, has a syscall write an untouched page and commits a page; `on-demand-exhaust` spends the quota and must end as `resource-policy`.

### 8.11 Security review of M6

**Reviewer:** Claude Opus 5.5 (low effort), 2026-11-13, at Deepwyrm `6382483..1b689c9` and Wyrmroot `7a4f2a0..dfb06aa`. Method: code reading; no tests run. No Critical or High defect. The entry assembly, the record's equality with the old path, index zeroing and release, the publisher's absent leaves, read-only return validation, the live-object counter and the weights were checked and found sound.

- **M6-1 (Medium): fixed** (`9dc2d21`). `dma_map`'s fill-in committed the range before any of `dma_map`'s checks, with READ alone, so a READ holder with a bogus resource could spend the creator's quota.
- **M6-2 (Medium): fixed** (`9dc2d21`). The fill-in walked a user-chosen length before the syscall checked it, up to 2^35 page lookups, without servicing BSP timers. Buffers are now capped (at most 17 pages each) and steps service the BSP's expiries.
- **M6-3 (Low): fixed** (`9dc2d21`) as above. The per-CPU guard ignored the thread and the mapping and could end a correct program.
- **M6-4 (Low): fixed** (`9dc2d21`). Page and tables were admitted separately, so a shared group could be overshot by up to three pages; a refusal other than quota is no longer reported as exhaustion.
- **Behaviour changes, accepted:** a missing stack top is a kernel `ud2` and a missing runtime binding halts, as at the other gates; a thread or binding mismatch in the gate ends the process with its page-fault record.
- **R1 (Low): fixed** (`40c0f23`). One commit step admitted each page with a linear registry scan and zeroed up to 16 MiB in a hold of T. A step is now 2 MiB, admitted once at its whole cost (nodes shared by its pages counted once); past the quota the longest start that fits is found by halving, at most ten admissions, so a commit still fills the quota exactly.
- **Test gaps:** §8.6's teardown and undo cases are closed in `40c0f23` (two Processes sharing an object with one torn down; an unmap and a protect over two mappings whose second batch fails). Open: the gate, the fill-in and the commit step run only in the guest probe, which does not reach a spurious fault, a table refusal or a read-only buffer; a weight-equals-frames check after mixed commits and faults; BSP expiries during a long fill-in.

## 9. Open-item ledger (2026-11-13)

Mike (2026-11-13): nothing stays "open" without an owner. Every finding, risk and test gap in this plan is fixed, accepted by Mike, or scheduled into a named stage whose exit depends on it. A stage does not close while any item below names it.

**Fixed in the 2026-11-13 sweep** (each with its commit when it lands):

| Item | From | Fix |
|---|---|---|
| Root proof does not check that another owner's tables point into this hierarchy | §5.3a | Reviewed safe by construction (below). Its tests found the fault path trusting a present leaf without checking whose tables it walked; fixed, with tests for a foreign candidate and a planted foreign entry (`e3edf97`) |
| A pin overlapping a large teardown's span panics (R2); a map's output pin widens it (R6) | §7.1, §7.3 | Reviewed safe (below): no pin or permit can exist then. The precondition is now checked before any unmap (`e3edf97`) |
| G1: `TrackedActiveTarget`'s span untested on the host | §7.1 | Generic `PinTrackedTarget`, host-tested (`4b2b7ab`) |
| G4: a batch starting mid-run of a multi-run backing untested | §7.1 | Tested (`e16e961`) |
| R7: concurrent creates allocate past the quota before admission | §7.3 | Per-CPU page reservations counted in usage (`e16e961`) |
| No test finalizes an object after a merge; none fails a zeroing step mid-allocation | §7.3 | Tested (`e16e961`) |
| No check that an on-demand object's weight equals its frames after commits and faults | §8.11 | Tested for commits (`e16e961`); a fault records its frames through the same `record_charged_pages` |
| No guest touch of a read-only syscall buffer on an untouched on-demand page | §8.11 | `bin/hello on-demand` sends a Channel message from an untouched page (Wyrmroot `43f8bc2`) |

**Review of the two soundness questions:** Claude Opus 5.5 (default effort), 2026-11-13, at Deepwyrm `e16e961`, read-only. Q1 (§7.1 R2): safe. Permits borrow the tracker under P, which teardown holds; every owned pin is drained with its blocked operation or held by a CPU still resident on the root, which teardown refuses. Q2 (§5.3a): safe for the low half. Every link goes through the journal's owner checks, and teardown walks only indices 0..256; the kernel half's primordial tables are never reclaimed.

**Also fixed outside the ledger (2026-11-13):** the SDK had drifted from Wyrmroot's Deepwyrm pin through M2–M6. Wyrmroot `5b62761` makes dev-boot refuse an SDK that does not pair, and SDK `f1fca4c` repins it.

**Already fixed, recorded here:** M4's "not yet" (locks held for the whole call) and G5 (lock-hold bound) were fixed by M4b (§7.2).

**Scheduled:**

| Item | From | Stage |
|---|---|---|
| M4 and M4b never exercised in a guest (no job maps over 16 MiB) | §7, §7.2 | **Closed with M5** (§10): its probes map, protect and unmap 256 and 512 MiB in every check boot |
| The stepped-call facade loop (stop between steps, a published inner step, the output) is live-only | §7.3 | **Closed with M5** (§10.14): probe 15 stops `churn-map` between steps three times a boot and the check requires one counted |
| L6's 44 ms fixed cost per new arena, never explained | §1 | **Closed with M5** (§10, probe 14): the cost was page-table work per page, not a fixed cost; a 256 MiB eager create takes about 40 ms |
| R1: the role table is one contiguous run of about 2.5% of RAM (§6.9a), and its first-fit carve (§5.3a R1) | §5.3a, §6.9a | **Fixed 2026-11-16**, Deepwyrm `9d62d5c` (§12.9, as built): the table is 61 bytes per page (104 before M7) and its RAM is taken in pieces. What is left: a map with almost no free run aligned to 2 MiB can run out of table frames or boot slots, and the boot then stops with a capacity error (§12.9, not shown); no map that does this is known |
| R4: allocation costs runs × free ranges | §6.9a | Fixed: `a7b15e3` (M7 step 1, §12.2 as built). An eager create's mean step fell from about 5.9 ms to about 1.9 ms in the check boots |
| The buddy allocator costs more instructions per step than the range list it replaced: commit 6%, eager create 4%, finalize 16% (counted under `--icount`, §12.5; the cause is not measured). The first report of this row, "commit 7 to 10% slower", was a wall-time figure | §12.2, §12.5 | Measured again at `c19513d` (§12.6, as built), against the kernel before M7: commit 1% more instructions per step, eager create 3% more, finalize 12% more, unmap 6% fewer. What is left is the finalize step. Its cause is not measured: this row first said "each free merges blocks", which was reasoning from the algorithm and not a count (one free of one page costs about 686 instructions by §12.6's per-function count; the old free was not counted per call). Mike, 2026-11-16: "See if we can get a cheaper free when we work on compaction." Scheduled: M7 step 4 (§12.1), whose design must include the free path and is measured against the 635 thousand instructions per finalize step of the kernel before M7. **Closed at M7's exit (§12.13):** a finalize step is 277 thousand instructions under `--icount` at `702f176`, and 21.9 µs under KVM against 53.3 µs at `189caa2` |
| Under `dev-boot --check --icount --smp` (four CPUs, QEMU running them in turn on one thread) the BSP stopped in `halt_forever` with interrupts off, once, in the icount worker's boot at Deepwyrm `5417329` (`.tmp/dev-boot/1794799279218597394`, `com1.cpu-state.txt`): `arm_current_normal_quantum` halts when `time::arm_scheduler_quantum` returns an error. Which error is not known. One candidate is `reconcile_bsp_hardware_arm` losing its eight tries to source changes made by other CPUs between programming the timer and rechecking, which would be a kernel fail-stop other CPUs can cause; not shown. One-CPU icount boots pass. The repeat boot (`.tmp/dev-boot/1794802348403868080`) failed the same way at another point in the script: the BSP halted at the same instruction, so it is two boots of two. The coordinator read the paths that can return the error: the clock sample and the shot computation do not fail on a jump in time, and under icount each write to the BSP's timer hands the other CPUs a long slice in which a deadline they register makes the recheck lose, which fits; still not shown | §12.5, §12.6 | M7 step 2, before 2b is built (it was to precede 2a's merge and did not: 2a merged first, since the halt is on main without it). **Cause found 2026-11-16** by the diagnostic boot (§12.7): the BSP's re-arm lost its eight rechecks to changes by other CPUs that did not move the earliest deadline, in the timer-service path. The two earlier boots halted in `arm_current_normal_quantum`, which reaches the same loop; they logged nothing, so their error is not shown to be the same. **Fixed 2026-11-16**, Deepwyrm `7892e55`, merged `18fed40` (§12.7, as built): the regression test is `source_changes_that_leave_the_earliest_deadline_keep_the_first_arm`, and `dev-boot --check --icount --smp` passed twice. `--icount --smp` is usable again |
| A kernel fail-stop in `halt_forever` logs nothing: `cli; hlt` with no record of the site or the error. Finding which of about twenty sites in `time/live.rs` halted the BSP took a diagnostic build and two boots | §12.7 | Built for the twenty sites in `time/live.rs` (§12.7 item 5, `7892e55`); no boot has halted since, so the record has not been seen on a target, and guest-test builds do not write it. The other `halt_forever` (`arch/x86_64/syscall/live.rs`) and its sites: **fixed, Deepwyrm `ed72f34`** (§13.10): it writes `halt line=<N>`, the caller's line. Not seen on a target either, for the same reason |
| CPUs that register a still earlier deadline inside each of eight consecutive windows of the BSP's timer arm, repeatedly, keep the BSP in its timer interrupt path while they do; due deadlines still expire and their wakes still run. Low, by reading; no boot has deferred once (`timer-arm deferred=0` in all five boots of §12.7) | §12.7 as built | **Closed by Mike**, 2026-11-19 (§13.20): `deferred=0` in 24 four-CPU KVM boots |
| `FrameRoleManager::from_boot_map_in`, the in-place constructor the kernel uses, never writes the `index_memory` field. It is correct today only because its static storage starts zeroed and zero is that field's `None`; `fn memory()` in `index.rs` reads it, and `grow_frame_roles` first sets it. Introduced in `996c6ca` (M6 step 1); found by the coordinator while reviewing step 2a | §12.3 | Fixed: `64abb16` (merged `c19513d`). The constructor writes the field and ends with a destructuring that names every field, so a later field without a write there does not compile. No host test: the constructor is built only for the kernel target |
| Since `9d62d5c` the role table is reached in 2 MiB pages through the table map; before, it was reached in 1 GiB pages through the direct map where the CPU has them. What that costs a real TLB is not shown by instruction counts | §12.9 | **Closed as not shown** with M8 (§13.11): the parts of a first touch that read the role table are 107 to 471 ns each |
| `memory/growable.rs`'s module comment still says the frame allocator uses `GrowableStore`; it no longer does | §12.2 | **Fixed 2026-11-16**, `6fd9700`, merged `9d62d5c` |
| R2: a step's hold grows with the backing's run count | §7.3 | **Fixed 2026-11-16** for backings of more than 16 runs, Deepwyrm `9114920` (§12.10, part 2 as built): a lookup walks the index, and the longest protect step of the check boot fell from 12.1 to 4.1 million instructions. A backing of 16 runs or fewer stays a chain, whose walk is at most 16 steps |
| Cancelling an indexed backing whole (a create that fails after its allocation, a failed zeroing) checks and frees every entry in one hold, as a chain's cancel frees every run. Allocation and conversion are one hold too | §12.10 | **Fixed, Deepwyrm `42159ae`** (§12.11, part 2 as built): the first hold takes 16 runs, the rest is built in steps, and an index that will not be used is freed by the finalize step |
| A close of an indexed object runs five finalize steps before it returns, two of them in one hold of the runtime lock (826,000 instructions, counted once in a probed boot). Why the call drains five times, and why one hold carries two steps, is not counted. The same structure serves on-demand objects, whose steps are twice as long | §12.10 | **Fixed, Deepwyrm `2ebf6ba`** (§12.11, item 11 as built): a hold runs at most one finalize step, and Wyrmroot's check (`b53b404`) requires the kernel's count of it to read 1. How many holds a close takes was not counted |
| With the index merged a commit step costs 3 to 4% more instructions than on main before it (about 1,600 to 2,000 a step, four boots), under the 5% line; the cause is not measured, and the boots do not allocate the same frames (the fragmenters' own eager objects are now indexed). Freeing the fragmented object in steps costs 16.7 million instructions against 9.5 million inline | §12.10 | M7 step 4 did not remove it: a commit step is 52.6 thousand instructions under `--icount` at `702f176` against 53.0 thousand at `19f6f1c`, so the 1,600 to 2,000 are still there. In time under KVM it is 17.0 µs (16.5 to 17.4) against 17.9 µs at `189caa2`; the kernel before the index was never timed. **Scheduled: M8**, which changes the first-touch path a commit step is part of and times it there (§12.13) **Closed** (§13.11): a step is 11.5 µs of taking and zeroing 512 frames and 1.9 µs of admission scans, which M8 step 2 removed |
| `frame_roles/manager.rs` is 1,507 lines, past the 1,500 a module is split at | §12.10 | **Fixed, Deepwyrm `42159ae`**: the page-table functions moved to `frame_roles/tables.rs`; `manager.rs` is 875 lines |
| Compaction (§6.8 item 3: move object pages to make contiguous room) is not built. Nothing a running system asks for needs more than one contiguous page, user mappings use no large pages, and the check runs a guest in fully fragmented memory (§12.12). Mike, 2026-11-16: "Approve all four" (decision 4, choice (a)) | §12.12 | Not scheduled, by Mike's decision. Reopened by any of: user mappings with 2 MiB pages; a device that needs contiguous DMA with no IOMMU; a per-run cost that step 4's cheaper paths cannot remove and that a job is shown to feel. Whoever designs one of those designs the migration with it |
| Writing one index entry while building costs about 92 instructions, most of it the direct-map address looked up again for every entry (`DirectMapIndexMemory::word`). The figure is an inference: a step of 65,536 entries cost 6.07 million instructions and one of 32,768 fell under 3.6 million; no per-function count was taken. It is about 10.5 million of the 107 million a fragmented 448 MiB create costs | §12.11, part 2 as built | **Fixed 2026-11-16**, Deepwyrm `65d03fe` (§12.12, node access as built): one lookup for a leaf segment. The cost of one entry was not counted again; the fragmented create fell from 106,832 to 96,928 thousand instructions |
| `memory/object.rs` is 1,915 lines (1,816 before step 3b part 2), past the 1,500 a module is split at | §12.11, part 2 as built | **Fixed, Deepwyrm `2ebf6ba`** (commit `0663c9f`, a pure move): `object.rs` is 1,399 lines, with `object/owed.rs` (222) and `object/release.rs` (313) |
| Under KVM the guest does not start its second CPU: `dev-boot --check --kvm --smp` stops after `[smp] cpu=0 apic=0 state=online` on both the PM-timer and the TSC clock, with the emulated VT-d's interrupt remapping on and the split irqchip (Wyrmroot `da9115b`, Deepwyrm `65d03fe`; `.tmp/dev-boot/1794881321730218743`). The same boot passes under the emulator. Not investigated; QEMU's stderr is not kept by the harness | §12.12 | M8, at its entry: M8 is the stage about more than one CPU and its times must be taken with four CPUs under KVM, so its first step is to find and fix this. M8 does not start its measurements while this row is open **Fixed 2026-11-17**, Deepwyrm `3d010db` (§13.2): the trampoline's descriptors carry the accessed bit |
| Under KVM `dev-boot --check` fails about one boot in twelve at `run bin/hello on-demand`: the job prints its budget line and exits normally with application status 0, and its last line, `on-demand ok`, written just before it returns, does not reach the shell. Seen once on `189caa2` and once on `8b73d2d` in 24 boots (`.tmp/coord/bpk2-main-8.log`, `bpk2-cand-4.log`), never in the emulator's boots. Not investigated: whether the line is lost in the job's write, in the kernel's stream, or by the shell at the job's exit | §12.12 | M8, at its entry, with the row above: M8's times are taken under KVM and its check must pass there every time Seen four times in about 56 KVM boots on 2026-11-16 and not once in the 63 of 2026-11-17, on the same and later trees **Fixed 2026-11-17**, Wyrmroot `91cbb30` (§13.2): the probe's writer waits for room in the job's two-record output queue. Found by reading; not reproduced on demand |
| With four CPUs under KVM kernel records are dropped when two CPUs log at once: `debug::OutputGuard` refuses a concurrent writer at once and callers ignore it. 7 of 11 `--kvm --smp` boots lost the BSP's records after the last AP parked | §13.2 | **Fixed, Deepwyrm `ed72f34`** (§13.10): a writer waits for another CPU's record; the step report counts refusals and the check requires none. `records-dropped=0` in each of the 53 boots that have passed since |
| With four CPUs under KVM a churn job (`hello churn-*`) ends with application status 2 in 4 of 11 boots; the probe cannot say which call failed. Not diagnosed | §13.2 | **Fixed in the probes, Wyrmroot `dfa8367`** (§13.10): the status now names the call; it was `churn-commit`'s create, refused at the job's MemoryObject count limit with every counted object closed and owed its finalization (measured). The churn probes wait such a refusal out. The kernel behaviour is the next row |
| A closed MemoryObject counts against its TaskGroup's MemoryObject limit, and its pages against the page limit, until its owed finalization is done. A job that closes faster than the steps drain is refused a create with `NO_RESOURCES` while it holds no object: measured under KVM on four CPUs, 64 of 64 counted, none live (`.tmp/dev-boot/1794940255041690852/com1.log`). The SDK's `mmap` returns that refusal as `ENOMEM` and does not retry (`posix/src/process.rs`), so a program that maps and unmaps large regions quickly can see it | §13.10 | M8 step 2: its design changes admission and decides where the wait belongs (a create or commit that would be refused while the caller's group has finalization owed takes owed steps or parks until they are done, or the SDK retries). Step 2 does not close without it. **Closed** (§13.15): the kernel waits out a refusal that owed work could admit; `--kvm --smp` 12 boots of 12 with probes that no longer wait |
| The kernel does not compile for the target with the `test-support` feature: `step_report::live::report` calls `debug::emit_early_record`, which that feature omits (found by step 0's worker building a guest-test image by hand; the same call is on `main` since the step report was added). No check builds a guest-test image (`kernel-check` clears the selector), so nothing showed it | §13.10 | **Deleted with its tooling** (Mike, 2026-11-19; §13.20, Deepwyrm `5288dba`) |
| An owed backing holds one of the registry's 64 reservation slots until it is freed, and a create that finds none free is refused with `NO_RESOURCES` (Mike approved the refusal, §12.11 decision 2). A job in fragmented memory can so hold the slots with abandoned creates and delay other processes' creates until finalize steps free them; the frames stay charged to the job, so its quota bounds the pages, not the slots | §12.11, part 2 as built | **Built** (§13.19 item 1): a create that finds no slot free while an owed backing holds one waits on the owed steps. The bound for each TaskGroup was not built, for the reason given there |
| R3: stepped calls never yield the CPU; creation's zeroing has no safe point | §7.3 | **Fixed in M5** (§10.1 item 5): every step loop and the create's zeroing yield at their safe points |
| Every first touch takes the global T, and usage is a linear scan | §8.9 | **Closed with M8** (§13.15, §13.17): usage is kept per group with the scan as its check, and a first touch inside a window is served under P alone |
| The fault gate, fill-in and commit step have no host tests (spurious fault, table refusal, BSP expiries during a long fill-in) | §8.11 | **Built** (§13.15 the gate, §13.17 part e4 the fill-in and the commit step) |
| Global frame exhaustion kills whichever process touches next | §8.9 | **Fixed, Deepwyrm `e19f1c3`, Wyrmroot `52972f9`** (§16.10): a pool refusal waits and system-init ends the job charged the most |
| A remote Stop meeting a Thread mid-handoff into or out of a suspension: three failures of one class, the last ("remote stop released execution ownership before deferred cleanup quiesced") unexplained; stopped under the stop rule | §10.13 | M5 step 7. The third failure's cause was found and fixed in §10.15 as built (`f04ea04`: a Thread resumed from idle holds a Running claim while its control is still `Resuming`); not reproduced live. Closed 2026-11-15 (§10.18): not seen again in about 200 `--smp` boots since `f04ea04`, the last 41 on the final kernel, and §10.17 reviewed the fix |
| An initiator can be stopped between its prepare hold and its completion: the trampoline polls for a Stop before `complete_remote_stop`. Before §10.15 the termination was then never completed; now the precommit panics on the staged outbox (audit D1) | §10.15 | Built: `bea8a57` (§10.16 as built): no Stop is published to a CPU that owns a pending termination. No boot can reach it (two Threads of one Process), so it rests on the design, its host tests and the review; its probe goes with the two-thread probe, root [`TOOLCHAIN_PLAN.md`](../../plans/toolchain/TOOLCHAIN_PLAN.md) step 3 (§10.18) |
| A Stop can meet a prepared switch whose destination already runs; stopping there would resume the destination from an overwritten continuation. Refused by a named panic, as before §10.15 (audit R2; step-6 review D-C was not unreachable). Seen live once in 21 `--smp` boots at `c1537d7` | §10.15 | Built: `bea8a57`, `3299f77` (§10.16 as built): refused at publication, and each hold that prepares a switch takes a published Stop first. Not seen in 54 `--smp` boots of the build and its diagnostic variant, and in none of the 40 final ones (§10.18): 0 in 94. At its earlier rate, about once in 60, a run that long without it has roughly a one-in-five chance by luck, so the boots support the fix and do not prove it; it rests on the design, its host tests and the review. Closed 2026-11-15 |
| The exception path's Retry loop never polls the mailbox, so a Stop published during its retries is not acknowledged (audit R3) | §10.15 | Built: `bea8a57` (§10.16 as built): the loop looks for a Stop under T in every iteration. No host harness and no boot forces it |
| Whether a completion can return `TerminateCurrent` while another initiator's Stop for the same Thread is pending, which the terminal handoff would never acknowledge (not traced) | §10.15 | Closed by §10.16 as built: a Stop published before the prepare hold is found by its check, one after it is refused while the termination is pending, and the Thread is already exited when the completion clears that |
| The first teardown step of a dead root panics if a shootdown on that root is still in flight (§10.17 B-1, Medium; a regression from §10.14) | §10.17 | Fixed: `ea1200d`, checked by the coordinator (§10.17). Closed 2026-11-15 |
| A Stop met at the exception path's first safe point panics the kernel with the Stop unacknowledged; a single-Thread job that faults fatally while init terminates it can reach it (§10.16 review DD2, High) | §10.16 | Built: `bea8a57` (§10.16 as built): the exception path reports the Stop and the reaper takes it. No host harness and no boot forces it |
| A second termination of a Thread on a CPU whose mailbox the first initiator has not yet reclaimed panics at publication (§10.16 review DD4, Medium; three CPUs) | §10.16 | Built: `bea8a57` (§10.16 as built): a mailbox that is not Idle refuses publication |
| The terminate syscalls return `WOULD_BLOCK` for a refused stop plan and Wyrmroot does not retry it (§10.16 review DD5) | §10.16 | Built: `bea8a57` (§10.16 as built): ProcessTerminate, TaskGroupTerminate and ThreadTerminate retry in the kernel; no ABI change |
| A dead job's teardown costs one step per 2 MiB of mapped range, paid by whoever runs on the BSP: owed 3 to 6 s in 3 of 22 `--smp` boots, and `terminate` once past wyrmsh's 1 s deadline. The third failure of its class; stopped under the stop rule | §10.13 | Built: `c1537d7` (§10.14 as built): owed at most 0.22 s in 41 `--smp` boots, no `foreign`; reviewed in §10.17. Final boots (§10.18): 0.06 to 0.29 s in 40. Closed 2026-11-15 |
| dev-boot's check that a Stop landed inside a map fails when the one `churn-map` kill lands at a call's first safe point or between two calls, which nothing counts (2 of 41 boots) | §10.14 | Fixed: Wyrmroot `b0d76c5`, probe 15 kills `churn-map` three times and the check needs one of them counted. One one-CPU and four `--smp` boots passed on Deepwyrm `f4a2cb2`, each with three counted map kills |
| A resumed wait returns to user mode with its releases in the shared cleanup queue, undrained (§10.15 review C1, High); the remote-termination initiator's holds end the same way (C2, Medium) | §10.15 | Built: `f04ea04`, `0757d11` (§10.15 as built); reviewed in §10.17. Closed 2026-11-15 |
| A Stop on a resumed Thread whose operation is not yet settled relies on the initiator having cleaned it (stop design review D-B, Medium) | §10.13 | Built: `f04ea04`; reviewed in §10.17. Closed 2026-11-15. D-C is the prepared-switch row above |
| §10.11 scheduled the second kernel security pass at default effort; it reported low, as did every review of 2026-11-14 | §10.13 | M5 step 7 (the review of the stage as built, its effort set in the request). §10.17's review was requested at high effort and still reported low. Decided by Mike, 2026-11-15: implementation goes to an Opus worker and the coordinator is the reviewer, security reviews included; the step's last review (§10.16 as built) is the coordinator's |
| A CPU spinning with IF clear in the Stop acknowledgement wait or in a termination's retry pause never acknowledged a TLB shootdown, so a sibling Thread inside a map or unmap would wait for it until its 1,000,000-step panic (§10.16 as built, F1; older than step 7 for the await, ProcessExit and the exception loop; needs one Process with Threads on two CPUs) | §10.16 | Fixed: `3299f77`. No host harness reaches these spins and no boot can until jobs start threads: its probe goes with the two-thread probe, root [`TOOLCHAIN_PLAN.md`](../../plans/toolchain/TOOLCHAIN_PLAN.md) step 3 |
| A timer deadline popped by the BSP's interrupt and claimed after the time lock is released finds its blocked operation already completed by another CPU, and the kernel panics ("primordial deadline wake drifted: StaleReservation"). Seen once, `.tmp/dev-boot/1794752830443914506`, under heavy host load; older than step 7 and outside the stop protocol | §10.16 | Fixed: `df41b9a` (merged `9f27199`), by an Opus worker, reviewed and checked by the coordinator. `claim_timeout_and_wake` treats a timeout claim whose ledger entry is gone as lost (`Ok(false)`), as the signal paths already did; wake keys are never reissued, so it cannot touch a later block, and the completing side's cancel tolerates a popped deadline. The timer-object expiry path does not have the race (its token misses after a cancel, close or re-arm). One host test, which fails without the change. Kernel host tests (1,376), clippy, `kernel-check`, `fmt`; the worker's boots: one on one CPU and three of four `--smp` passing, the fourth a silent `terminate` (row below). No boot exercises the window |
| Under a host load of 8 to 19 (16 cores, unrelated jobs), `--smp` check boots fail on wyrmsh's one-second deadline with no kernel panic: 2 of 12 at `c45799e` and 1 of 12 at `50523ea` (the code of `3299f77`), interleaved. Three forms: `unavailable: memory` after a spawn, a silent `terminate` then `wait … foreign`, a persistence command timing out. The kernel's termination syscalls in those boots took about 6 ms with no retry; what init does in the missing second is not known | §10.16 | The final boots (§10.18), at a host load of 3.4 to 8.1, had none in 41. So the failures follow host load and are not shown to be a kernel defect; what init does in the missing second was not timed. **For Mike at M5's close:** leave the check as it is, known to fail on a busy host, or give Wyrmroot's check a margin (a `dev-boot` change, with wyrmsh's one-second deadline its own question). **Mike, 2026-11-15: leave it as it is.** A boot that fails this way on a loaded host is re-run; no margin is added |
| Finalization of an on-demand backing stayed owed for 2.9 s in one of the 40 final `--smp` boots (`.tmp/dev-boot/1794755755750099404`), against 0.14 to 0.97 s in the others and 0.90 s in step 6 (§10.12). The boot passed. Presumed, not shown, to be step-5 review R5 (Low: with the BSP in user code that makes no syscalls, steps come one per tick) | §10.18 | Mike, 2026-11-15: bound it first; M5 step 8 (§10.19). Measured there: over 32 boots one object never waited more than 0.39 s and no gap between steps passed 7.5 ms; the long owed stretches are objects overlapping in the queue. The 2.9 s did not recur and its cause is not shown. One unbounded case was found by reading (row below); the probe (§10.19) then measured that case at no more than about 25 ms while init ticks, so it does not explain the 2.9 s either. At M5's close it had not recurred in the 124 boots since that carry a step report (longest 1.04 s, a boot with the probe's three 512 MiB objects). Carried to M8, which changes what finalization and first touch hold of T: if it recurs, the report's wait and gap lines say whether it was objects overlapping or a stall |
| Nothing wakes the BSP when an owed finalization or teardown is queued. If it is halted idle and the other CPUs make no syscalls, no step is taken until its next hardware deadline: the earliest pending wait or Timer deadline, else the clock's maintenance arm (1 s on the TSC clock; a quarter of the PM timer's wrap otherwise, 1.17 s or about 300 s by its width, not established). An idle AP takes no step. Not seen: the gap line would show it and never passed 7.5 ms in 32 boots (§10.19) | §10.19 | Fixed: `b72eb02`, `fec1c26`, `9032966` (§10.19, revision 3 as built). A hold off the BSP that leaves a queue of owed work newly non-empty, or retires the bootstrap's root with teardown owed, wakes the BSP. Mike, 2026-11-15: build the probe. Built: Wyrmroot `1dc2efe` (§10.19, the probe). Measured there: with a job spinning off the BSP, the longest gap is 4.4 to 6.8 ms with the wake and 14.5 to 22.2 ms without. The row's "next hardware deadline" is in today's product init's 25 ms resident tick, so the missing wake cost at most about 25 ms per queueing, not a second; the wake makes the bound independent of that tick. `dev-boot --check` now requires the kernel's `owed-wakes` line |
| While finalization is owed, one syscall of a thread on the BSP takes about seven finalize steps (one at each BSP safe point it passes), 2.3 ms on QEMU TCG, and a BSP timer gate up to four. The thread on the BSP, usually init, pays for it; each step is still one bounded hold. Seen in the probe's diagnostic boots (§10.19) | §10.19 | **For Mike at M5's close, with the deadline row:** accept it as how the queue empties quickly, or cap the steps one BSP syscall takes. **Mike, 2026-11-15: accepted** |
| The step report left a stepped call's timing slot open after its last step, so finalize and release steps taken on that CPU afterwards were neither counted nor timed (22 to 63% of finalize steps counted), and "no finalize step exceeded 0.9 ms" (§10.12, K R-1) covered a subset | §10.19 | Fixed: `0ade84d` (merged `03e3a9d`). Over all steps the longest finalize step is 0.79 ms on one CPU and 1.06 to 2.52 ms with `--smp`, the wait for P included; K R-1 stays closed on that figure (one hold, about a millisecond of work, against 131,000 frames before) |
| A teardown step is timed with `timed()`, not `timed_nested()`: taken inside another call's timed step (it needs the allowance a `NO_MEMORY` return grants), it overwrites that call's start and the call's step goes unrecorded. Report only; not shown to occur in a boot (§10.19) | §10.19 | Fixed: `b72eb02` (`StepTally::timed` keeps the outer call's start and records both steps), with a host test |
| The arena bookkeeping has no lock (step-5 review R4) | §10.11 | Root [`TOOLCHAIN_PLAN.md`](../../plans/toolchain/TOOLCHAIN_PLAN.md) step 3, with threads |
| A publish that clears a large leaf holds a pin span widened to the whole 2 MiB slot (§18.1 decision 4), so a live pin anywhere in the slot (an atomic-wait word, a parked call's output) refuses a partial unmap or protect of any other page of the slot, where at 4 KiB only the pinned page conflicted. A job has one thread and holds no pin while it unmaps, so no job can reach it today | §18.5 | Root [`TOOLCHAIN_PLAN.md`](../../plans/toolchain/TOOLCHAIN_PLAN.md) step 3, with threads and the two-thread probe: thread A waits on a word in a slot, thread B unmaps another page of it; decide then between a retry in the SDK and a real split of the leaf |
| After M10 a 4 KiB first touch looked 3 to 5% slower (1,199 to 1,248 ns a page against 1,135 to 1,171), cause unknown | §18.5 | **Closed as not real** (§19.4): the kernel before M10 and the one after, three `--kvm --smp` boots each, give 1,196 to 1,243 and 1,192 to 1,233, and the serve's parts match within a few ns |
| No host test reaches the live 2 MiB serve after its plan | §18.5 | **Built**, Deepwyrm `344771e` (§19.4): the sequence and the candidate arithmetic are host-built over traits, ten tests. The live trait implementations are reached by the boots only |
| The kernel's grace expiry (no policy relieves an episode) has host tests only | §16.10 | **Built**, Wyrmroot `d9bbda3` (§19.4): the check's second boot runs under the kernel's policy and requires one expiry |
| Init as a waiting toucher has no frame reserve and would end at the grace (M9 security review, risk) | §16.10 | **Reviewed, cannot occur** (§19.4): only a touch of an on-demand page waits, and init, the loader and every resident create eager objects only (`wyrmroot-runtime` passes no create flag). Whoever gives a resident on-demand memory gives it its reserve |
| §15.9's long holds of T under KVM are closed as the host without a host-side measurement | §16.10 | Kernel side closed (§16.10). Host side (§19.4): QEMU's threads are preempted 2,100 to 3,800 times a boot; how long each lasted cannot be read without privilege (`kernel.sched_schedstats` is 0). Reopened as §16.10 says |
| Review D-1's two-thread probe: a map parked mid-call whose output page another thread unmaps returns `BAD_ADDRESS` with its steps unmapped (jobs cannot start threads; Mike, 2026-11-14) | §10.8 | Root [`TOOLCHAIN_PLAN.md`](../../plans/toolchain/TOOLCHAIN_PLAN.md) step 3, once jobs can start threads |

**Accepted by Mike (2026-11-13)**, as recommended; §5.3a R1 is instead superseded by M7, which carves the role table from buddy blocks:
§5.2a R3 (AP trampoline's writable alias), R4 (1 GiB pages gated on the BSP's CPUID), R5 (a map needing over 2048 tables stops the boot), R6 (large leaves and MTRRs), R10 (guest-test usercopy uses user addresses); §5.3a R3 (a second proof on one root panics), R4 (O(slots) scans), R5 (`start_position` scans); §6.9a R2 (whole-table scans at boot); §7.1 R3 (a racing pin sees `Conflict` for the whole call), R4 (tables built by undone batches stay uncharged until teardown); §7.3 R1 (handles re-resolved per step), R4 (a protect in steps can refuse a W+X alias), R5 (pieces left by a stopped caller keep their leases).


## 10. M5 design (2026-11-13; revised after its review, §10.7)

M5 lets a job use what M2–M6 made possible. Today a job gets 16 MiB, 4 MemoryObjects and 10 mapping slots, the SDK's `mmap` serves everything from at most four eager arenas of at most 16 MiB, and nothing tells userspace how much RAM exists. Facts below come from a read-only survey (Claude Sonnet 5.5, 2026-11-13) checked against the code; byte costs are field-layout estimates to be measured in step 1.

### 10.1 Decisions

- **Budget (Mike, 2026-11-13; §3 item 3):** each job's MEMORY_PAGES limit is half of the RAM free once init's resident services have started, capped by the platform config's size when one is set. Init computes it once per boot, before the first job, so every job of a boot gets the same budget. *Refinement (§10.7 finding 6; accepted by Mike, 2026-11-13):* a resident reserve is set aside first, so the budget is half of (free − reserve), and all jobs together are held to (free − reserve) by a parent group (item 5).
- **Overcommit (§11; accepted by Mike for the SDK, 2026-11-13, §10.7 finding 3):** four jobs at half each can promise twice what the jobs' parent group allows. An eager create past the parent's limit fails with `RESOURCE_POLICY`, and one that finds no frames fails with `NO_MEMORY`, as now. The SDK reserves on-demand memory (item 8), so, as on Linux, `malloc` of a large block rarely fails and running out shows up on touch: a job over its own budget is ended on the touch (Linux's memory-cgroup OOM kill of the job), and frame exhaustion ends the toucher until M9's killer chooses a victim instead (§8.9).
- **Calls yield the CPU (Mike, 2026-11-13; §10.7 finding 2):** M8's yield moves into M5 instead of capping a call. A call in steps (map, unmap, protect, commit) yields the CPU at its safe points when its quantum has expired, and `MemoryObjectCreate`'s zeroing gets safe points between its steps (stop and yield), so neither a GiB-scale call nor a single CPU can hold the machine (§7.3 R3). How a call resumes after yielding is settled in step 1 against the scheduler's model (item 5).

### 10.2 Deepwyrm

1. **How much RAM: a TaskGroup memory topic, scoped.** A new `object_get_info` topic, `DW_OBJECT_INFO_TASK_GROUP_MEMORY_V1`, on a TaskGroup handle with INSPECT, returns a 32-byte record: the group's own MEMORY_PAGES limit and usage, the smallest headroom (limit − usage) over the group and its limited ancestors, and the free frame count. The free frame count is filled only for the root TaskGroup (the one boot gives init); every other group gets zero there, so a job holding INSPECT on its own group learns its budget and nothing system-wide (§10.7 finding 1). Init reads it on the root group; jobs never hold a TaskGroup handle, and get their budget from init (item 5). Locking: the query holds T (as every info query does) and takes P inside it for the free count, which is the T-then-P order. Free frames are the allocator's free-range sum; admission does not read it (exhaustion is found at allocation), so the record is a snapshot, not a promise. `[[object_info]]` topics carry no phase in the schema, so the topic needs none.
2. **Mapping slots: 10 → 64 per AddressRegion.** Every region has the same count, so all 32 regions pay: about 6.4 KB static per slot, about 410 KB at 64 (versus 64 KB now). *Measured 2026-11-13, replacing the estimate of about 90 KB:* from the production kernel's stack-size section, the map, unmap and protect frames grow with the slot count and with the object, lease and registry pool sizes, because the region and object models copy whole arrays into locals. At 64 slots the stepped map's direct call chain needs about 487 KB of the 512 KiB thread stack (`commit_specs` 147 KB, `prepare_replace` 125 KB, `handle_address_region_mutation` 51 KB), so 64 slots stay off (Deepwyrm `31827e1`) until those working arrays live in static scratch owned under T (each runs inside one hold, so one set suffices) and the frames no longer scale with slots or pools. The whole syscall path's direct-call chain is about 263 KB before M5's pool raises and 287 KB after (the 130 KB `PayloadFinalizer::finalize_chain`, which grows with the registry, is the deepest), so the scratch move covers the finalizer too. Teardown may instead run on the 256 KiB reaper stack. *Built (2026-11-13):* `cargo xtask kernel-check` replaces the old `kernel/tests/x86_64_memory_target_artifact` gate (`#[ignore]`d, refused the pinned lane, required the dropped `DEEPWYRM_ACCEPTED_REQUEST`, assumed 16 thread stacks, built retired selectors; Mike chose a lean check over its repair, 2026-11-13), which is deleted. It builds the production kernel and an analysis copy through the pinned target lane (`DEEPWYRM_EMIT_STACK_SIZES` adds `-Z emit-stack-sizes` and links with `--emit-relocs`), and checks: production is a static ET_EXEC image with no test-only symbols or selector markers (moved from the old gate); the analysis copy's `.text` and `.rodata` are byte-identical to production; and each kernel stack's deepest direct-call chain, plus a 1 KiB allowance for the entry assembly's saved state, leaves a quarter spare. It reads the ELF itself, with no host LLVM tools: frames from `.stack_sizes` (prologue-decoded for precompiled builtins and assembly), call sites from the kept `.text` relocations, calls through `.rodata` slots resolved from the image, the bound runtime's jump to its trampoline and the reaper handoff's callback named by hand. Panic and formatting edges are cut (terminal; inline stack probes make an overflow a guard-page fault, not corruption). Any recursion fails except VT-d `free_level` (one call per page-table level, depth 4). Stacks, from the entry assembly: the 512 KiB thread stack (syscall, preemption gates, exceptions, with any interrupt or exception nested on top), the 256 KiB privilege-entry stack (interrupts from user mode), the 256 KiB reaper stack and the 16 KiB IST stacks. Dynamic dispatch (trait objects, function pointers in writable memory) is not bounded statically; the measured half paints each kernel stack when it is bound and has `dev-boot --check` report and bound every stack's high-water mark after the probes. *First run, at Deepwyrm `0cf12a6` (the pair Wyrmroot `c955a6a` pins):* the thread stack needs 368,896 of 393,216 usable bytes (the map chain: handler 25 KB, region mutation 45 KB, three map layers 41 KB each, `commit_specs` 75 KB, `prepare_replace` 89 KB; reading relocations finds edges the earlier disassembly prototype missed, so its 287 KB was low). **The reaper stack fails:** process teardown (`unmap_inactive_userspace` → `AddressRegion::unmap` → `commit_specs` → `prepare_replace`) is bounded at 301,736 bytes, past the whole 256 KiB stack. With the pre-M5 pool sizes the same chain is 242,776 bytes (inside the stack, without the quarter spare), so M5's pool raise (`2384295`) pushed it over. The privilege-entry and IST stacks use about 1 KB each. *Fixed without static scratch (2026-11-13):* the frames were copies, not working storage. (1) `MappingFinalReleases` was sized by the registry (640 entries, 20 KB, several copies per frame) though one transaction drops at most `2 * BATCH + 1` pins; it is now a fixed 129 entries for up to 64 slots (Deepwyrm `62c8ee9`). (2) Channel finalization returned a 16.6 KB `WakeBatch` by value through four layers and collected drained-transfer releases in a registry-sized array; the finalizer now keeps one batch per chain and the releases go straight to its pending list (`62c8ee9`). (3) The replace plan (19.5 KB at 64 slots) was built in `plan_replace`, returned, and moved into `PreparedReplace`, which was returned again; the caller now owns one plan and lends it to the transaction, and `commit_specs` builds the next mapping set once. With those, 64 slots pass: thread stack 201,344 and reaper 173,024 of their usable bytes. No lock or static scratch was needed, so nothing new is held across page-table publication. The reaper's deepest path is now Channel receive (`collect_changed`, 67 KB), the same batch-by-value pattern, owned with the rest of the pool-sized frames by the OS stack plan's C4.
3. **Per-job MemoryObjects: 4 → 64,** with the production ledger following: `JOB_OWN_MEMORY_OBJECTS = 64`, `JOB_REGION_MAPPINGS = 64`. `MEMORY_PEAK` 81 → 321 and `REGISTRY_PEAK` 346 → 586. A job's leases are bounded by its region's 64 slots, not by its objects plus 61, so `MAPPING_PEAK` is 53 + 4 × 64 = 309, not 565 (§10.7 finding 11). Pools: memory 384, leases 320, registry 640; the bootfs entry below raises `BOOTFS_ENTRY_PEAK` 17 → 18. Step 1 checks each against the geometry tests, which change with them. *Since OS stack plan C1 (Deepwyrm `679fb3d`, 2026-11-13) the kernel holds only its pools, in `kernel/arch/x86_64/pools.toml`; this demand ledger is Wyrmroot's `tools/xtask/src/kernel_demand.rs`, which the product build checks against them. `BOOTFS_ENTRY_PEAK` left with it: the archive's entry bound is Wyrmroot's own parser limit, not a kernel pool. Step 2's baseline changes edit Wyrmroot's ledger, not the kernel.*
4. **Released on unmap (§10.7 finding 5).** M6 has no decommit, so a partial `munmap` of an on-demand mapping would keep the pages under the unmapped part charged until the object dies. For an on-demand object with no handle left (only leases, which is how the SDK holds its mappings), an unmap or a lease's split releases and uncharges the committed pages that no remaining lease covers, in the unmap's own steps. An object anyone still holds a handle to keeps its pages, since the holder may map them again. *Ordering (found 2026-11-13 while designing it):* releasing at one unmap's settlement is not enough, because two leases may map the same object pages: if both are unmapped concurrently, the second unmap's settlement could free frames that the first unmap's shootdown has not yet removed from every TLB. So each on-demand object counts the unmap transactions in flight that removed one of its leases (raised in the hold that removes the lease, lowered at that transaction's settlement), and the release runs only when the count falls to zero and the object has no handle: every lease removal's shootdown has then settled, and the pages no live lease covers are mapped nowhere. The release clears index entries, so it is idempotent; a fault or fill-in can commit only under a live lease, which keeps those pages. Host tests: two leases over the same pages unmapped with interleaved settlements, a partial unmap under a live overlapping lease, and an object whose handle closes after the unmap (it keeps its pages until finalization, as today).
5. **Yield at safe points** (§10.1). Each safe point between steps of a stepped call, of `MemoryObjectCreate`'s zeroing and of the commit and fill-in steps checks for a stop (as now) and for an expired quantum, and on expiry gives the CPU to the next runnable thread before taking its next step. The step's state lives in the call's facade frame, so the design (resuming on the same kernel stack, or a restartable continuation, whichever the scheduler supports) is settled in step 1 against the scheduler and the stop and preemption rules of §8.5, and reviewed before it is built. Host tests drive a chain with a quantum that expires every step.

### 10.3 Wyrmroot

6. **Platform config:** a new bootfs entry, `system/bootstrap/platform-config-v1` (WRPC v1: magic, version, size, `u64 job_memory_bytes_max` and `u64 resident_reserve_bytes`, zero meaning none and the default respectively, reserved fields zero; strict, bounded, fail-closed). The product builder writes it; the dev-boot product sets a cap (item 11's probe needs one) and the default reserve.
7. **Init:** after its resident roles are READY and before it accepts a job, init reads the memory topic on the root group. The reserve is `resident_reserve_bytes`, or by default the larger of 256 MiB and one eighth of free. Init creates one jobs TaskGroup under its own with MEMORY_PAGES = free − reserve, so all jobs together can never take the residents' reserve (§10.7 finding 6), and every job group is created under it. A job's budget is `min((free − reserve) / 2, cap)` in pages, saturated to `DW_TASK_GROUP_LIMIT_UNLIMITED − 1`, since the limit's maximum means unlimited (§10.7 finding 7). The job limit table is built at run time instead of the `JOB_TASK_GROUP_LIMITS` constant; `JOB_MEMORY_OBJECTS` becomes 64. **Failure is never "no cap" (§10.7 finding 8):** if the topic cannot be read, the config is missing, malformed or truncated, or free is not above the reserve, init logs the cause and uses the old 16 MiB budget, still under the jobs group (if the jobs group itself cannot be made, under init's own group; accepted by Mike, 2026-11-14, §10.11). Init gives each job its budget in the job-v2 startup record (a new field), and the shell's `status` shows it.
8. **Repin** Wyrmroot and the SDK to the new Deepwyrm together (memory `sdk-pin-follows-wyrmroot`), with Wyrmroot's consumer of the new topic constant and record in `deepwyrm-syscall`, and Wyrmroot's docs.

### 10.4 SDK

9. **`mmap` by size.** Every anonymous mapping that does not go to an arena gets its own on-demand MemoryObject and mapping: non-fixed requests of 1 MiB or more, and every `MAP_FIXED` request (§10.7 finding 13). Reserving costs one index page, and `munmap`, whole or partial, returns what it covers (item 4). `mprotect` on a dedicated mapping goes straight to the kernel and may split it, at most two more slots; on arena pages it stays `ENOTSUP`.
10. **Arenas scale with the budget (§10.7 finding 4).** Requests under 1 MiB stay in arenas, now on-demand and reserved large (each the job's budget divided by `MAX_ARENAS`, at most 1 GiB), so small allocations are limited by the budget, not by 4 × 4 MiB. The fixed 4096-page bitmaps give way to a two-level bitmap sized at arena creation from the arena's own memory. A freed arena page is re-zeroed on reuse only if it was handed out before, so pages never touched are never committed.
11. **Running out:** the image takes 3 of 64 slots and arenas at most 4, so a program can hold about 57 dedicated mappings at once. Past that, and when a split finds no free slot, `mmap`, `munmap` and `mprotect` return `ENOMEM`, not `EINVAL`.

### 10.5 Guest proof (`dev-boot --check --sdk`, 2 GiB guest)

12. `bin/hello` reports the budget from its startup record and checks it against init's logged computation; init's own read of the topic is checked in the boot log against a second read of the free count and the jobs group's limit. A job's own read of the topic (if it held a group handle) returns zero free frames, tested on the host.
13. It maps an eager object larger than 16 MiB and touches every page, then protects and unmaps it in steps: M4's and M4b's first guest run with eager backing (§9 ledger). Usage, read through `status`, drops back after the `munmap`, including after a partial one (item 4).
14. It times a large eager create and map and prints it, re-measuring L6's 44 ms fixed cost on the direct map and the longest time one step holds the CPU (§9 ledger). Explaining the 44 ms, if it remains, is part of this step, not only measuring it.
15. A job is stopped while a large map is in its steps; once it is reaped, its jobs group's usage is back to what it was and the free count (init's read) matches. That a stop landed between steps, rather than before the first, is shown by the kernel's step counter for the call in the boot log. A published inner step and its output are covered by the same probe stopping after the first step has published.
16. An SDK program allocates past the old 16 MiB ceiling (one `malloc` of 256 MiB and more than 16 MiB of small ones) and frees them, and SQLite runs as before. A second program allocates past its budget and is ended with `RESOURCE_POLICY`; a third fills its 64 slots and gets `ENOMEM`. The dev-boot config's cap is shown to bound the budget.

### 10.6 Steps

1. Deepwyrm: the scoped memory topic, slots and per-job objects with the geometry, release on unmap, yielding at safe points (designed and reviewed first, item 5), and the stack-size check; host tests; development tier.
2. Wyrmroot and SDK repinned; the platform config entry and builder; init's reserve, jobs group, run-time budget and limit table, and the startup-record field; `status`.
3. SDK: `mmap` by size over on-demand objects, scalable arenas and `ENOMEM`; its host tests replace the arena tests.
4. Probes 12–16 in dev-boot, with §10.8's yield coverage (review D-1).
5. Independent security review of the stage; fixes; §9 ledger and an as-built record. *Review done and its batch fixed, 2026-11-14 (§10.11); the stage's as-built record is §10.18.*
6. *Built 2026-11-14 except the Stop failure that stopped it (§10.13).* *Added by step 5 (§10.11):* step the finalization of an on-demand backing (kernel R-1), designed and reviewed first; measure the holds the step report does not see (that finalization, §10.9 item 8's release cost, §10.10 item 8's teardown latency); close probe 14's per-page cost; then a second kernel security pass at default effort over what the first did not cover. Also from §10.11: cap the fallback jobs limit at free − reserve, and check that the SDK run reads `memory-test slots`' exit status. M5 does not close before this step.
7. *Added by step 6's stop (§10.13), 2026-11-14. Built and checked 2026-11-15 (§10.18).* Build the two designs that answer it, each with its host tests, at the development tier:
   - first §10.15 revision 2 (every hold ends drained of the cleanup queue; the stop's handoff classified once), after its Q3 check. It goes first because its hold-end assertion makes a mistake in the new teardown step fail at the hold that caused it;
   - then §10.14 revision 2 with its progress rule (a dead root torn down by mappings, then tables).

   - *§10.14 is built and integrated (2026-11-15, Deepwyrm `c1537d7`, merged as `fdaa5a4`; "As built" in §10.14).* Its boots showed dev-boot's map-stop check can miss the one `churn-map` kill; the probe is made to kill it more than once (Wyrmroot, this step).
   - *§10.15 is built and integrated (2026-11-14, Deepwyrm `b9095c5`; "As built" in §10.15).* Its audit found three more stop defects, all older than this step. They are designed together in §10.16, reviewed independently. *Mike approved §10.16 revision 2 on 2026-11-15, with the retry in the kernel (item 3); it is built in this step.* *Built and integrated 2026-11-15, Deepwyrm `3299f77` ("As built" in §10.16), with three changes from the coordinator's review.*

   Then repeated `--smp` boots on the result, reporting the stop panic's count and `owed-longest-us` against step 6's figures (§10.12, §10.13); a security review of §10.16 as built, by the coordinator (§9; §10.14 and §10.15 have theirs in §10.17); and the stage's as-built record (step 5). *The diagnostic lanes `lane/stop-diag` (`60d965b`, `7fbf0b3`) and `lane/m5s7-teardown-diag` (`69b450b`) were retired and their branches deleted on Mike's word, 2026-11-15; their commits were never integrated.* M5 does not close before this step.

**Step 2 as built (2026-11-14).** Wyrmroot `505198a` and SDK `d62590a`, pinning Deepwyrm `23972de` (the typed `object_get_task_group_memory_info_v1` in `deepwyrm-syscall`). Items 6–8 as designed, with these as-built facts and changes:
- *The record is 48 bytes,* not 32 (the generated `DwTaskGroupMemoryInfoV1`). Bootstrap passes init the root TaskGroup, so init's read carries the free count.
- *Init has no log stream,* so "init logs" (item 7, probe 12) is init's plan held for the boot and reported on request. WRLJ minor 3 adds `QUERY_MEMORY`/`MEMORY`: the plan (budget, jobs limit, reserve, cap, free when planned, source, fallback cause) with live reads of the jobs group's usage and the free count. Probes 12, 13 and 15 read it.
- *The shell's `memory` command, not `status`, prints it* (item 7): `status` is one query to consoled's snapshot, and joining a second query to init into it would give one command two failure paths. Accepted by Mike, 2026-11-14.
- *Startup record:* a job's INIT gains a `u64` budget after its role records, as WRLP 1.14 (`JobV2`) and 1.15 (`JobV2Namespace`), replacing 1.12 and 1.13. The SDK keeps it in `Process::memory_budget` for step 3.
- *Config:* WRPC v1 is 64 bytes; byte counts must be whole pages. `xtask product` sets no cap; dev-boot caps a job at 512 MiB, which binds in the 2 GiB guest (planned free about 1.86 GiB, reserve 256 MiB, jobs limit about 1.61 GiB). Init reads the config from the bootfs it already maps, so it needs no further MemoryObject (§10.7 risk). The kernel demand ledger counts the jobs group (one more TaskGroup and handle).
- *`hello on-demand-exhaust`* now spends the quota after READY, committing an object four times the budget. Committing a whole 512 MiB budget, or mapping a 2 GiB object with the CPU hogs running, takes longer than init's one-second READY timeout, which first showed as `loader-failure`.
Checked: host tests of every changed crate, `xtask test clippy`, `xtask test fmt`, the SDK's host tests; `dev-boot --check` on one CPU, `--smp` and `--sdk` on Deepwyrm `23972de`, Wyrmroot `505198a`, SDK `d62590a`.

**Scheduled for step 4 (observed 2026-11-14).** In one development boot, init's READY timeout ended a job partway through committing about 512 MiB while two CPU hogs ran. The shell's reply then stalled for the check's whole 180 s. Nine deliberate repeats (a job committing toward its quota before READY, ended by the same timeout, three without the hogs and six with them) did not stall, and each returned the jobs group's usage and the free count to their earlier values. Probe 15 (a job stopped while a large commit, map and create are in their steps, on the product and the yield-everywhere kernels) must cover this case and show no stall; a reproduction is diagnosed and fixed in step 4.

**Step 4 findings and decisions (2026-11-14).**
- *The step-2 stall is reproduced and explained.* A job ended by `TaskGroupTerminate` has its whole user address space unmapped inside the terminator's syscall (`complete_task_group_termination` → `attempt_exited_root_teardown` → `unmap_inactive_userspace`, one transaction per mapping, interrupts off). Measured in dev-boot under QEMU TCG (no KVM for this user, so not hardware times) with a diagnostic lane (`lane/term-diag`): 0.59 s for a job with 64 MiB touched on demand, 1.79 s for one with a 256 MiB eager mapping; the unmap is all but about 5 ms of it, about 27 to 35 µs a page. Init's reply then misses wyrmsh's 1 s control deadline, and the late reply leaves the shell's later requests out of step, so the next one hangs (as in step 2, where the READY timeout's termination ran long). Since the time grows with the job's memory, this breaks §10.1's rule that no call holds a CPU at GiB scale.
- *Mike (2026-11-14): queue it and step it.* Termination returns once its targets are stopped and exited; the teardown of each exited root is queued and done in bounded steps where the kernel drains its cleanup work, as release on unmap is (§10.9), with the dead job's charges falling as it goes. Designed in §10.10, reviewed independently, then built. wyrmsh also discards a reply that does not answer its current request. *(Correction, 2026-11-14: it does not. At its one-second deadline wyrmsh prints `unavailable:` and exits, and consoled restarts it with an empty job table; that is why `wait` then answered `foreign`. Step 4 keeps init inside the deadline instead: §10.10 revision 4.)*
- *Probe 14 so far:* an eager 256 MiB create takes about 0.1 s (the direct map's zeroing), but map, protect and unmap each take about 2 s with the hogs running, so L6's "fixed" cost is per-page page-table work, not zeroing. Which per-page operation costs it is found in step 4.
- *Mike (2026-11-14): review D-1's two-thread probe* (a second thread unmaps a parked map's output page; the map returns `BAD_ADDRESS`) *waits for jobs to have threads.* Jobs hold no Process handle, so a job cannot start a thread; the probe moves to the toolchain step that gives jobs threads (§9). The rest of D-1 stays in step 4.

8. *Added by Mike, 2026-11-15 (§10.18).* Bound how long a queued finalization stays owed (§10.19). *The first design was withdrawn the same day: the worker's check found its premise false. Revision 2 measured first (built, `03e3a9d`). Revision 3, the wake of an idle BSP when owed work is queued, was approved by Mike the same day and is the bound.* **Built and checked 2026-11-15** (§10.19, revision 3 as built): Deepwyrm `9032966`.

### 10.7 Design review

Claude Opus 5.5 (default effort), 2026-11-13, at Deepwyrm `988540f`, read-only. It confirmed the pool arithmetic and found six Medium and seven Low items, all taken into the design above:

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| 1 | Medium | The topic would show system-wide free RAM to any job given INSPECT on a group, and jobs hold no group handle, so probe 9 could not work | Fixed: free count only on the root group; jobs get their budget in the startup record (items 1, 7, 12) |
| 2 | Medium | At GiB budgets, creation's zeroing and stepped calls hold a CPU for seconds without yielding (§7.3 R3, scheduled for M8) | Fixed in M5: Mike moved M8's yield into M5 (§10.1, item 5) |
| 3 | Medium | With on-demand `mmap`, running out ends the job on touch instead of returning `ENOMEM` | Accepted by Mike, 2026-11-13: Linux-style overcommit (§10.1, §11) |
| 4 | Medium | Small allocations still capped at 4 × 4 MiB | Fixed: arenas sized from the budget, scalable bitmaps (item 10) |
| 5 | Medium | `munmap` returned memory only when the whole object went | Fixed: release on unmap for handle-less on-demand objects (item 4); `ENOMEM` for split exhaustion (item 11) |
| 6 | Medium | Jobs together could starve the residents | Fixed: a reserve and a jobs parent group holding all jobs to free − reserve (§10.1, item 7); the change to the rule accepted by Mike, 2026-11-13 |
| 7 | Low | Saturating to `u32::MAX` means unlimited | Fixed (item 7) |
| 8 | Low | Init's failure behaviour unspecified | Fixed: logged fallback to 16 MiB, never no cap (item 7) |
| 9 | Low | No tool measures the stack | Fixed: stack-size artifact check (item 2) |
| 10 | Low | Lock order, the "same truth" claim, the phase and the topic name were wrong | Fixed (item 1) |
| 11 | Low | `MAPPING_PEAK` overstated; `BOOTFS_ENTRY_PEAK` omitted | Fixed (item 3) |
| 12 | Low | The probes could not prove what the §9 ledger needs, and missed the cap, `munmap` usage, slot exhaustion, over-budget and `status` | Fixed (items 12–16) |
| 13 | Low | Large `MAP_FIXED` stayed eager | Fixed (item 9) |

Risks it raised: re-zeroing never-touched arena pages (fixed, item 10); pages a failed syscall's fill-in committed stay charged until unmapped, as on Linux (accepted by Mike, 2026-11-13); the registry scan per admission grows to 640 slots (already M8's, §9); 64 slots in every region's static storage (kept: per-region sizing is not worth a separate pool now); whether init needs another MemoryObject to read the config (step 2 measures it and adjusts the baseline ledger if so).

### 10.8 Yielding between steps: design (2026-11-13)

From a read-only survey (Claude Opus 5.5, 2026-11-13, at Deepwyrm `b29a611`), checked against the code; paths are under `kernel/src/`, P is `arch/x86_64/mm/activation/primordial.rs`.

**What exists.** A thread switch is a real kernel-context switch (`arch/x86_64/kernel_context.S`; `syscall/live.rs` `switch_kernel_context`): the outgoing thread is suspended inside the kernel on its own stack and resumes there, possibly on another CPU. It happens today only at four shallow gates in `live.rs`: the syscall return loop, `SuspendCurrent` in the trampoline (how a blocking wait parks), the timer pre-IRET gate and the page-fault gate. Interrupts are off for a whole syscall (`syscall/msr.rs` FMASK includes IF), so a quantum that expires mid-call is seen only at the return boundary. The safe points between steps check for a Stop and nothing else.

**Why not switch inside the step loop.** The step loops are methods on the per-CPU facade (`&mut self`, `self.cpu` cached), and the switch code's rule is that the CPU's carrier is never borrowed across a switch (`live.rs` ~1989): after a switch the thread may run on another CPU whose facade another thread holds. The phase reservation (`syscall/stationary_runtime.rs`) and the cached `UserCopyRoot` (`address_space.rs` ~1308) are also tied to one CPU and one hold. A user-visible restart (rewinding RIP with rewritten registers) cannot carry the map's pins, allocator placement, undo-on-failure or create's unzeroed allocation, and would change the ABI.

**Design: yield the way a wait parks** (revised after its review, below).

1. **The yield point.** Before the runtime guard is taken (as the return loop does), the safe point services the quantum deadline; then, as today, it polls Stop, and reads the reschedule request, returning Stop, Yield or Continue. Every step loop uses it: map, unmap and protect; the fill-in; the commit; and `MemoryObjectCreate`'s zeroing, which gains safe points between its steps (so a Stop can land there too). A resumed call always takes one step before it honours a new request, so wake preemption cannot keep it parked without progress.
2. **What is parked: data and one allocation, never a pin or a CPU.** On Yield a loop commits its phase and moves its step state into a per-thread parked-call record: the `RegionSteps` chain (snapshot, undo pieces, progress), the request, and for the fill-in the buffer index. A map or create drops its output pins before parking and pins them again on resume; if the user range is gone by then, the call fails as if its first preflight had, undoing what it made (a map unmaps its steps, a create cancels its backing) and returning `BAD_ADDRESS`. So a parked call holds no pin (pins are a global 32-entry tracker), and no `UserCopyRoot`, phase, journal, usercopy window, CPU index or shootdown, all of which end within a step. The only resource in the record is create's `BackingAllocation`. Nothing is held when the record is filled: each step's holds and shootdown finish before the loop advances.
3. **Create's quota reservation is per thread, not per CPU.** §7.3 R7's reservation (`ObjectRegistry` `reserved`, one slot per CPU) would be overwritten by another create on the same CPU while one is parked, and released by the wrong one after migration. It becomes one slot per thread (the thread-identity capacity), taken and released by the creating thread under T, and counted in usage as now.
4. **Switching.** The trampoline's Yield arm runs the end of dispatch (runnable-work notifications, quantum-cancellation drain), prepares the preemption and switches (the frame was never authorized, so there is nothing to revoke), as the return loop does; on resume it re-reads the carrier, reopens the usercopy window after a fresh entry safe point, and calls the facade's continue method, which takes a fresh phase and `UserCopyRoot` at every safe point (never caching the root across one) and re-enters the call: for the fill-in, the whole dispatch chain from the fill-in on. The frame's return is authorised only when the call finishes, as today; §8.5's binding recheck is the safe point's own.
5. **Ownership and termination.** The record moves between the per-thread table and the running call only under T, the lock termination holds, so a Stop racing a resume is settled once. *As built (changed from the reviewed text, which settled the record in `terminal_cleanup`'s collection and beside `finish_terminal_adapter_resources` on every termination path):* a Thread that ends while parked never runs again (retirement removes a non-running Thread from the run queue in the hold that marks it exited), so its record is settled by a sweep under T in every finalizer drain and before every park: the create's reservation ends and its backing is freed with P beneath T. The sweep covers every termination path at once; settling before each park keeps one table slot per kernel stack (review R-1 below).
6. **Tests.** Host tests drive each loop with a reschedule request raised at every step, a Stop at every step, a Stop at the first safe point after a resume, a resume on another CPU, an output range unmapped while parked, termination of a parked thread through each termination path, and two creates on one CPU with one parked; each checks that no pin, lease, frame, charge or reservation is left and that usage never exceeds the limit. The stack check (§10.2 item 2) covers the Yield arm and the resume path. In the guest, probe 15 stops a job parked mid-call; the two-thread probe on one CPU needs a way to place both threads on one CPU, which step 4 finds or the probe runs on a one-CPU guest.

**Design review (2026-11-13).** Claude Opus 5.5 (default effort), at Deepwyrm `3ffa232`, read-only. Parking at the trampoline was found sound in principle. All items are taken into the design above:

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| D1 | High | Create's quota reservation is per CPU; parking lets another create overwrite it, or release the wrong one after migration, so usage can pass the limit for as long as a call is parked | Fixed: per-thread reservation, settled on termination (items 3, 5) |
| D2 | Medium | After a resume, a Stop at the first safe point would panic on the map's output pin with no user root, or the stale root would be reused | Fixed: no pin is parked and the root is fresh at every safe point (items 2, 4) |
| D3 | Medium | Item 5's first version settled in the execution domain, which cannot take P or reach frame roles; the real precedent is `terminal_cleanup` and `finish_terminal_adapter_resources` | Fixed (item 5) |
| D4 | Low | The map parks no authorization pin; "authorize before switching" was wrong for an unfinished call | Fixed (items 2, 4) |
| R1 | Medium | A Stop racing a resume could be settled twice or never | Fixed: the record moves only under T (item 5) |
| R2 | Low | Wake preemption could keep a call parked without progress | Fixed: one step per resume (item 1) |
| R3 | Low | The deadline service takes the time and scheduler locks | Fixed: serviced before the runtime guard (item 1) |
| R4 | Low | Parked output pins could exhaust the global 32-entry pin tracker across jobs | Fixed: nothing is parked holding a pin (item 2) |
| R5 | Low | Parking lengthens the windows of §7.3 R1 and R5 (another thread maps into found room, or retargets a handle) | No new class: needs MODIFY on the region, as accepted by Mike for §7.3 R1 and R5 (2026-11-13) |
| Q4 | — | No step state may embed a CPU | Stated (item 2) |
| Q6 | — | Dispatch tail, exhaustive matches in the test runtimes, fill-in re-entry, record storage (about 5 KB per thread for `RegionSteps<_, 64>`), stack check of the resume path, placing two threads on one CPU | Taken into items 1–6; the record storage is counted in step 1's static-memory measurement |

**As built (2026-11-14).** Deepwyrm `e764e51`, with `3c100e7` (review R-1); `0f3299c` before them fixed `xtask clippy` under `pinned-cargo host` and four lints in release on unmap. A safe point between steps (`at_step_safe_point`) services the quantum deadline before the runtime guard and reports a reschedule request; the loop then lets its pins go, commits its phase and parks (`ParkedCall`: region steps, commit, fill-in cursor, or a create with its unzeroed allocation). The call returns `YieldCurrent`; the trampoline switches as the return path does, then after a fresh entry safe point calls `continue_parked_call`, which takes the record under T. A resumed map or create pins its outputs again or fails with `BAD_ADDRESS`, undoing what it made (`RegionSteps::abandon`). Zeroing gained safe points; a Stop there frees the backing and ends the reservation. The table holds 32 records (the thread-stack count). Checked: kernel host tests (1,317); `xtask clippy`; `kernel-check` (thread stack 209,576 of 393,216 bytes, reaper 173,024 of 196,608); `dev-boot --check` on one CPU, `--smp` and `--sdk`. A diagnostic build that yields at every allowed safe point (lane `lane/yield-force`, commit `21d7b7c`, not for merge) also passed all three boots: 58 to 97 parks per boot (maps, commits and fill-ins), every one resumed, and 5 to 7 real switches mid-call in the one-CPU and SDK boots. No multi-step create and no termination of a parked Thread ran in those boots.

**Security review (2026-11-14).** Claude Opus 5.5, default effort, at Deepwyrm `e764e51`, read-only. No Critical or High defect. The sweep was found sound, resting on four invariants: a Stop is published in the hold that marks its target exited; an exited scheduler-current Thread spins at its safe point until its Stop arrives; a Thread parking after its safe point acknowledges its Stop only after parking; and retirement removes a non-running Thread from the run queue in the termination hold.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| D-1 | Medium | Item 6's loop tests are missing: the loops live in the target-only facade, so no host test drives them, and no guest probe yet parks a create or ends a parked Thread | Scheduled into step 4 (§10.6), below; needs Mike's acceptance of the scheduling, since a host harness for the facade does not exist |
| D-2 | Low | The plan did not record item 5's change or item 4's absent revoke | Fixed: items 4 and 5 above |
| R-1 | Low | An ended Thread's record could outlive its kernel stack until the reaper's drain, so a 33rd park could panic | Fixed in `3c100e7`: ended records are settled before every park |
| R-2 | — | A wake preemption that keeps a request pending while preemption retains the Thread makes every step park and resume | Costs time only; progress holds (item 1) |
| Q-1 | — | Could a fill-in record be made for a terminal request? | No: `handle` intercepts terminal requests before the fill-in |

**Scheduled for step 4 (review D-1).** Probes 13 and 15 run twice: once on the product kernel and once on the yield-at-every-safe-point diagnostic build (rebuilt from `lane/yield-force` onto the step-4 kernel). Probe 13's eager create larger than one zeroing step parks and resumes its zeroing; probe 15 stops a job while a large map, and separately a large create, is parked. Afterwards the jobs group's usage and init's free count are back to their earlier values (no frame, charge or reservation is left) and the diagnostic reports each parked Thread's record settled. A map whose output page is unmapped by a second thread while the map is parked returns `BAD_ADDRESS` with its steps unmapped. *Done in step 4 (2026-11-14), except the two-thread case, which waits for jobs to have threads (§10.6):* the diagnostic rebuilt onto Deepwyrm `c4cae84` (lane `lane/yield-force-s4`, commit `c530860`, not for merge) passed `dev-boot --check` on one CPU, with `--smp` and with `--sdk`, all memory probes included. Parks (map, commit, fill-in, create) per boot: 591/1676/4900/123, 1114/5174/3644/1174 and 1697/1693/121634/70; in each, resumed plus settled-at-Thread-end equals the parks (7,285 + 5, 11,105 + 1, 125,088 + 6), so no record was left. Jobs stopped mid-map and mid-create in each boot left usage and the free count at their bases.

### 10.9 Release on unmap: design (2026-11-13)

From a read-only survey (Claude Opus 5.5, 2026-11-13, at Deepwyrm `a7be811`), checked against the code; paths are under `kernel/src/`. It refines item 4.

**What the survey changed.**
- **No per-page decommit exists.** The on-demand index (`memory/frame_roles/index.rs`) frees only a whole backing (`release_index`, at finalization).
- **A transaction replaces every lease of its region.** `AddressRegion::rebuild` releases all old mappings' leases and requests one per resulting spec; `PreparedReplace::commit` (`memory/object/lease.rs`) moves pins between them. So "a lease of object X was removed" is not a count of slots: it is the object pages the old leases covered and the new ones do not.
- **"No handle" is not "only leases".** A DMA mapping (`dma_map`) holds an internal reference and keeps committed pages mapped in the IOMMU with no lease. A MapAuthorization or a lookup also holds one. Releasing on "no handle" alone could free frames a device can still write.
- **Settlement runs under T alone on the pending path** (`finish_address_region_mutation` merges the held releases without P), but freeing frames needs P (the frame-role manager).

**Design (revision 4, after the reviews below).**
1. **Removed translations.** While `prepare_replace` plans the transaction (so item 3's coverage pin can be retained while failure is still allowed), and applied at its commit: for each on-demand object, the object pages whose (virtual address, object offset) translation some released lease had and no new lease reproduces are the transaction's removed range for that object. This counts a translation removed even where another lease (an alias) still covers the page (third review, L1); the release still frees only pages no live lease covers. A transaction's range is bounded by its mappings; the hull below is two numbers either way (L3).
2. **Pending range.** Each on-demand object slot in `MemoryObjectAuthority` gains `released: Option<(u64, u64)>`, the hull (lowest start, highest end) of removed ranges not yet released. The commit (T+P) widens it. The hull is cleared only when a release finishes it or the object finalizes, so ranges removed while a handle existed are not forgotten (review F5).
3. **Nothing settles early.** Since Deepwyrm `3e857a1` (review F1) a removed lease's pin is held until its transaction's shootdown settles: `HeldReleases::merge` releases it on the settlement, `settle_locally` at once on paths no other CPU can observe (quiesced teardown, primordial rollback). A removal that only shrinks or splits a lease moves the old pin to the new lease and holds none (second review, B-1), so `prepare_replace` also retains one **coverage pin** for each on-demand object with a removed range that holds no removed lease's pin in this transaction, while it can still fail; commit hands it to `UnmappedLeasePins` with the removed leases' pins, and it is released with them. `rollback` and every error return of `prepare_replace` release coverage pins like its extra pins (never final: the leases are untouched), and the Drop assertion covers them (L2). While any removed translation of an object is unacknowledged, its internal references therefore exceed its live leases' pins, without relying on the global shootdown lock S (L1). Each object needs at most max(its held pins, 1) entries, which is at most its released leases, so `UnmappedLeasePins` keeps its `MAX_MAPPING_BATCH` bound and no frame grows (third review, R1).
4. **Candidates (as built, after Mike's decision below).** The object registry notes every non-final release of a MemoryObject reference that leaves it no handle: a held or coverage pin released on its settlement (`merge`, `settle_locally`, so every teardown path, review F4), a handle close, a DMA unmap, a lookup or authorization released. The notice is the slot index in a ring sized by the registry, with one `queued` flag per slot set on push and cleared only when that entry is popped (second review, B-2): a slot is queued at most once at any time, whatever finalizes or reuses it meanwhile, so the ring cannot overflow, and it is apart from the cleanup queue and its one-final-release-per-slot bound (review F2). A popped slot is judged by whatever occupies it then. Finalization drops the record and its hull, so a new occupant starts empty. Since every release that can make item 5's check pass leaves no handle, it posts a notice; dropping a notice that cannot release now loses nothing.
5. **Release.** The release queue is served where the cleanup queue is drained, which holds T and P, one step per drain. A step runs after the drain's cleanup pops, pops the head slot and clears its flag. If the slot holds no on-demand object whose registry slot is `Live` (a final held-pin release leaves it `Finalizing` until the cleanup queue finalizes it), the step ends: finalization frees everything (L2). Otherwise the step requires that the object is live, on demand, has no handle (`handle_refs == 0`, a new registry accessor) and no internal reference beyond its live leases' pins (no removal in flight, DMA mapping, authorization or lookup). If so, it builds the object's live-lease intervals once, then visits at most 4096 index entries of the hull from the low end, an absent subtree counting as one entry and skipping its span (third review, R2, Q1), and frees each committed page no live lease covers: each is unlinked from the index, its frame freed, and the object's charge lowered. Index nodes stay (they go at finalization). The object's charge falls by checked subtraction in a new registry helper beside `record_charged_pages` (which only adds), lowering the slot's weight, so its TaskGroup's usage, which sums those weights, falls too (L3). The hull's low end moves past the examined index span, covered pages included; a later removal widens it again. If hull remains, the slot is pushed back to the tail with its flag set. If the check fails, the hull is kept for the next candidate.
6. **Why that is safe.** A page is freed only when no live lease covers it, so no PTE maps it after the transactions that removed its leases. Internal references equal to live leases' pins means every such transaction's held pins (its removed leases' and its coverage pin) were released, which happens only on its settlement, so no TLB holds it. No handle, DMA mapping or authorization means nothing can map, commit or DMA it again except through a live lease, whose faults commit fresh zeroed pages. Commits through a handle (`memory_object_commit`, `dma_map`'s fill-in) cannot happen without a handle, and no path makes a handle from an internal reference. The check is repeated at every step.
7. **Kept, not released:** an object with a handle keeps its pages; so does one with a DMA mapping, an in-flight authorization or a lookup. When the last of those goes, its release posts a notice (item 4) and the next drain releases what no live lease covers. *Mike (2026-11-13): candidacy at last handle close and DMA unmap is built (option 2), rather than accepting the wait until the next removal or finalization.* The remaining delay is one drain: retention of the charge, never a use of a freed frame.
8. **Cost.** A step visits at most 4096 index entries in one hold. *As built,* finding the uncovered runs rescans the lease pool for each cover and gap it passes, at most `LEASES` × (the object's leases + gaps) slot checks, about 10^5 at production pools; and one drain may drop up to the registry's capacity of notices that cannot release now, each a lookup over the object and lease pools (about 4.5 × 10^5 checks). Both are bounded; whether they matter is measured with the rest of M5's latency at step 5's exit, where building the intervals once per step is the change if it does (code review L3). A release spans as many steps as its hull needs; the hull can span the whole object (review F3: pages committed through the handle before it closed count too), which is why the release is stepped rather than bounded per transaction.
9. **Tests (host).** Two leases on one object over the same pages, unmapped by two transactions with interleaved settlements (the first settlement queues nothing that can pass the check; the second frees the pages); a partial unmap under a live overlapping lease (nothing freed); a partial unmap with nothing overlapping (the removed pages freed and uncharged, the rest kept); a handle closed after the unmap, then another lease of the object unmapped (the first hull released too); an object with a DMA mapping and no handle (kept); a candidate whose object finalized first (dropped); a hull larger than one step (released over several drains, the flag set until the last); duplicate candidates (one queue entry); a partial unmap (shrink) of a handle-less object's lease, with a queued candidate stepped while that unmap's shootdown is pending (nothing freed until it settles, then the removed pages); a queued slot finalized and reused before its pop (one entry, judged against the new occupant, whose candidacy is not lost); a step on a slot left `Finalizing` by a process exit holding the last lease (ends, no fail stop); an alias in one region whose translation is removed while another lease covers the page (coverage pin held, nothing freed until both are gone); a rolled-back transaction (coverage pins released, none final); teardown of one of two processes mapping a handle-less object, through each teardown path (the dying process's exclusive pages freed). Each checks the charge, the frame count and that no page a live lease covers changed.

**Review (Claude Opus 5.5, independent, read-only, 2026-11-13, of revision 1 at Deepwyrm `e7a5586`).** Mechanism sound against the code given the global shootdown lock S and per-address-space serialization; build after F1–F3.
- **F1 (High, existing code, not §10.9):** `PreparedReplace::commit` released removed leases' pins before the shootdown's acknowledgement; only a final release was held. A handle close elsewhere could then finalize the object and free frames a remote TLB still mapped, breaking H0 §12.6. Confirmed (`drain_finalizers` does not wait for a pending shootdown). **Fixed** in Deepwyrm `3e857a1`: the pins are held in `HeldReleases` until the settlement; regression test `a_family_g_unmap_holds_its_final_release_until_merged` fails on the old commit. The reviewer's extension to `dma_unmap` does not hold: its VT-d IOTLB invalidation drains and polls to completion before the pin returns (`arch/x86_64/vtd.rs` `iotlb_command`). Lookup pins need nothing more: with lease pins held, no lookup release can be the last while a translation is unacknowledged.
- **F2 (Medium):** release requests had no type or capacity on the cleanup queue, whose bound assumes one final release per registry slot, and were not deduplicated. **Fixed in design:** item 4's flagged queue, sized by the pool.
- **F3 (Low):** the per-release cost bound was false (a hull can span the whole object). **Fixed in design:** item 5 steps the release, item 8 restates the cost.
- **F4 (Low):** two teardown paths were not covered. **Fixed in design:** item 4.
- **F5 (Low):** the hull was cleared even when the release did not run, and "one interval per old lease" was wrong with aliases. **Fixed in design:** item 2 keeps the hull; item 1 no longer claims it.
- The reviewer's restatement of why in-flight state matters (a request queued earlier, drained during this transaction's pending shootdown) is now carried by item 3's held pins rather than a counter.

**Second review (Claude Opus 5.5, independent, read-only, 2026-11-13, of `3e857a1` and revision 2 at Deepwyrm `bc09bd6`).** The F1 fix is sound: every production commit of a replace routes removed-lease pins through `HeldReleases` or a provably local `settle_locally`; `merge` is reached on every path; capacity cannot overflow. Revision 2 was not ready to build:
- **B-1 (High, design):** a removal that only shrinks or splits a lease holds no pin, so internal references equal live leases during its pending shootdown and a queued candidate's step could free its pages; such an unmap also produced no candidate. **Fixed in design:** item 3's coverage pin.
- **B-2 (Medium, design):** the dedup flag and queue had no lifecycle across finalization and slot reuse (overflow, or a lost candidacy). **Fixed in design:** item 4's slot-indexed queue.
- **Question (primordial retirement on SMP), resolved:** each CPU's kernel execution root is a private PML4 whose low half stays empty (`arch/x86_64/mm/activation/address_space.rs` `KernelExecutionRoot`), the kernel uses no PCID or global user pages, and the primordial Process is quiesced first, so no other CPU can hold a primordial user translation at its teardown; `settle_locally` there is sound.
- **Note (primordial map, Low):** construction's map asserts its releases are empty, which now also counts held pins; every primordial segment and the stack is its own object mapped once, so none is held. Kernel-driven, unreachable from user input; left as is, since a held pin there would be a construction bug and the assertion fails stop on it.
- Item 7's delay is retention only, not a hazard, but can last the object's life if no later removal happens.

**Third review (Claude Opus 5.5, independent, read-only, 2026-11-13, of revision 3 at Deepwyrm `93e1496`).** No Critical, High or Medium defect; ready to build once its Lows are in the design. Checked and held: every lease removal goes through `PreparedReplace::commit`; no other path removes coverage (protect requires READ, map refuses overlap, a region cannot finalize with mappings, termination uses the teardown paths); the release check is exact (one pin per lease, every other holder raises a counter); faults, handle commits and DMA fill-in resolve through live leases or handles in each hold; user pins block removal; stepping misses nothing; the slot queue's lifecycle is sound; charging is consistent. Lows, all **fixed in design** (revision 4): L1, an alias in one region could lose a translation with no pin held, safe today only through the global lock S (item 1 counts removed translations, item 3 holds the coverage pin); L2, rollback must release coverage pins, and a step must require a `Live` registry slot or it fails stop on a `Finalizing` one, reachable by a process exit (items 3 and 5); L3, wording (items 1 and 5). R1 (stack) taken: coverage pins only for objects with no held lease pin, keeping the 64 bound. R2 and Q1 taken (item 5). Q2 is item 7.



**As built (Deepwyrm `c7daf0e`, review fixes `ef4326b`; 2026-11-13).** Revision 4 plus Mike's candidacy decision (item 4 is now the registry's notice ring rather than a memory-side queue). The region computes removed translations (`removed_translations`, `memory/address_region/region.rs`); `prepare_replace` widens each on-demand record's hull and retains coverage pins (`memory/object/lease.rs`); the registry posts notices (`object/mod.rs`); `MemoryObjectAuthority::release_unmapped_step` (`memory/object.rs`) and `FrameRoleManager::decommit_on_demand_range` (`memory/frame_roles/index.rs`) release; the live drain runs one step after the cleanup pops (`primordial.rs` `release_unmapped_step`). `xtask kernel-check`: thread stack 209,384 of 393,216 usable bytes (was 201,344), reaper unchanged at 173,024. Host tests in `arch/x86_64/mm/journal/release_tests.rs`, `object/tests.rs` and `memory/address_region/tests.rs`; removing the coverage pin, its rollback release or the L1 fix each fails one.

**Code review (Claude Opus 5.5, independent, read-only, 2026-11-13, of `c7daf0e` with `3e857a1`).** No Critical, High or Medium defect: no path frees a page a live lease, DMA mapping, handle or unacknowledged translation can reach; the coverage pin and 64-entry bound hold; the release check is exact; the charge subtraction cannot underflow; freed frames are reused only through zeroing paths, as at finalization. Lows:
- **L1 (fixed):** `removed_translations` computed pages by subtracting a wrapping delta, which panics with overflow checks when a mapping's object offset exceeds its address (release builds wrapped correctly). Now computed forward from the offset, checked; test `removed_translations_follow_the_offset_even_above_the_address`.
- **L2 (fixed where host-reachable):** added a hull released over several drains with requeue, two unmaps of the same pages settling in turn, a protect that removes nothing, and a two-level absent-node skip. The three teardown paths reach candidacy through `settle_locally` and the registry hook, which the host tests exercise; the paths themselves run only in the live kernel, which `dev-boot --check` boots and exits processes on. A lookup or authorization blocks the release through the same internal count as the DMA-style test.
- **L3 (scheduled):** item 8's cost, measured at M5 step 5.
- Plan text brought up to date (items 4, 7, 8).

### 10.10 Queued, stepped teardown of an exited root: design (2026-11-14)

Mike's decision of §10.6's step-4 findings. From a read-only survey (Claude Opus 5.5, 2026-11-14, at Deepwyrm `7b0f701`), checked against the code; P is `arch/x86_64/mm/activation/primordial.rs`.

**What exists.** Five paths tear an exited Process's root down at once, through `attempt_exited_root_teardown` (P ~5713): `complete_task_group_termination`, `complete_process_termination` and `complete_thread_termination` on the terminator's kernel stack, and `finish_terminal_successor` and `continue_terminal_after_primordial_root` on the terminal reaper stack (a Process's own exit, and a CPU leaving an exited root, design §11.2.12 rule 3). Each holds T, takes P for `unmap_inactive_userspace`, which removes every mapping in one transaction per mapping, then `finish_quiesced_process_root_retirement` (S beneath P, `retire_quiesced_root`, the root pin's release, `drain_finalizers`). None may fail (a failure panics). A root with a resident CPU (`LeftToResident`) is not recorded anywhere: the resident tears it down when it leaves. The boot paths (`finish_terminal_teardown`, `RetirePrimordialToIdle`, `unmap_primordial_userspace`) tear down boot images, which are bounded, and are not changed. Waiters see `EXITED` before the teardown (`collect_retired_pins`), but cannot run until the terminator lets T go.

**Design (revision 4, after three reviews below and step 4's runs).**
1. **Owed, not done.** Where the five paths decide `TearDown` today, they instead queue the Process as *teardown owed* and return: a `SlotQueue` (`object/slot_queue.rs`) indexed by the Process's registry slot, holding the full `ProcessKey` (slot and generation), one flag per slot, so a Process is queued at most once and the queue cannot overflow. **The bootstrap (primordial) Process is never queued** (second review C2): its teardown stays synchronous on every path, as do the child branch of `complete_primordial_launch` (first review D3) and the boot paths; all are bounded by boot images. `LeftToResident` is unchanged: the resident's leaving reaches the same decision and queues. Termination's status, its `EXITED` wakes and its reply are unchanged.
2. **Where a step may run** (first review D1, second review C1). A step reuses `unmap_inactive_userspace`'s machinery, which opens a page-table mutation session on the CPU's active root. It runs where that root is either a Process root whose Process is not EXITED (syscall returns, between family-G steps, the BSP's timer gate when it interrupted such a Process, a page fault's return, item 7), or the primordial publisher root once the bootstrap has exited and its userspace is gone (the idle visit, item 5; the reaper already tears down from that root). Elsewhere the drain skips the stage and keeps the queue. An entry is never dropped for being skipped. *Revision 4 (third review D-2, R-2):* a step also needs an **allowance**, a per-CPU flag (`step_report.rs`) set at the timer gate when it interrupted user code, at a page fault refused for memory (item 7), when a syscall returns `NO_MEMORY` or `NO_RESOURCES` (its return drain is item 7's syscall arm), at the BSP's idle-suspend poll and in the idle visit; the step consumes it. Every other drain (syscall entry, step safe points, the reschedule check, the terminal handoff) skips the stage, so one entry from user mode takes at most one step. Syscall entry grants none: when it did, init paid for every dead job's teardown and missed the shell's deadline.
3. **One step.** The step pops the head entry and revalidates it: a `ProcessKey` whose slot was finalized or reused (`process_info` fails) or whose root is already retired is dropped (second review R-e); a CPU resident on its root, requeued (its leaving queues it anyway); the CPU's own current Process, requeued; otherwise EXITED, quiesced and bound are asserted, since nothing else changes a queued Process. It then removes at most 2 MiB (`FAMILY_G_STEP_BYTES`; 16 MiB before revision 4, see below) of the lowest remaining mapping with `region.unmap(start, len)` under P (a front shrink of one spec; no large pages, so no table split), settles locally (no resident, no PCID) and requeues at the tail. A step that finds no mapping retires the root (S beneath P, `retire_quiesced_root`, the root pin's release) and does not requeue; since the primordial is never queued, the publisher root is never retired by a step. Everything is rebuilt each step from the key; nothing is held between steps. A step costs the 2 MiB unmap plus one region rebuild, O(mappings + leases) (first review R5). *Revision 4 (third review Q-3):* the "own current Process" case is an assertion, since a queued Process has exited and the current one has not.
   *Step size (revision 4, step 4's runs).* A family-G step and a teardown step hold T throughout. At 16 MiB a step held T for about 30 ms under QEMU TCG; with four CPUs, a job mapping 256 MiB in a loop kept init's few syscalls queued behind it long enough to miss wyrmsh's one-second deadline (the `memory` probe right after `spawn churn-map`; lock timing in a diagnostic lane showed no wait over 75 ms, but a wait of about 30 ms on nearly every T acquisition). At 2 MiB the probes pass and a 256 MiB map runs about twice as fast (640 to 320 ms). The journal batch stays 16 MiB; the step is an eighth of it.
4. **No recursion, bounded stacks** (first review Q2, R3; second review R-f). The step's retirement is its own function that pushes its releases onto the cleanup queue; `finish_quiesced_process_root_retirement` keeps its drain for the synchronous paths. `drain_finalizers` runs the stage once, after `release_unmapped_step`, then pops the cleanup queue until it is empty again. The step is `#[inline(never)]`. `xtask kernel-check` names `native_runtime_idle_scheduler` as the target of the indirect idle-scheduler edge, so the reaper-into-idle path and its drains are bounded, and must pass.
5. **Progress when idle** (first review D1; second review C1, R-c, Q-b). Once the bootstrap has exited and its userspace is gone, an idle BSP with teardown owed makes a visit before it halts: it switches from the kernel root to the primordial publisher root with the reaper's switch (`prepare_terminal_primordial_root_switch`), takes one step, and switches back, keeping the idle bookkeeping (`physically_executing` idle, `last_scheduled` the primordial identity) the reaper's `FinishGenericChild` sets; then it opens an interrupt window (enabling interrupts briefly) before the next visit, or halts when nothing is owed. *Revision 4 (third review D-1, R-1):* one visit per pass of the idle loop, which goes back through the timer service and `schedule_next_on` between visits; the visit uses `on_root_switch_flight` and the guard-free execute, as `terminate_current` does. While teardown is owed the loop does not halt: it opens a one-instruction window (`sti; nop; cli`), services the rendezvous latch and goes round. The same holds where the BSP idles in place on a blocked Thread's live root (idle-suspend, which D-1 found missing): its runtime answers `idle_work_remains`, and the suspend loop then opens the window and polls again instead of halting. A self-IPI to end the coming halt was tried first and cannot work: the local APIC driver refuses its own ID as a destination, and the boot panicked under `--smp`. No visit happens while the bootstrap still has userspace, so the visit can never be resident on a root another CPU is tearing down. Jobs start only after init runs, and the bootstrap exits as it hands off to init, so this costs no progress for jobs; a service that ended before that is stepped at syscall returns. *Corrected 2026-11-15 (§10.19): the last clause is no longer what the code does. An ordinary syscall return takes no teardown step. A step needs the per-CPU allowance, which is granted only at the BSP's user-mode timer gate, at a fault refused for memory while work is owed, at a syscall that returns `NO_MEMORY` or `NO_RESOURCES`, at the BSP's suspend-idle poll and at the idle visit; every syscall entry ends a leftover allowance. A service that ended before the bootstrap's exit is stepped at those points.*
6. **The end of the boot** (first review D2; second review R-a, R-g). Power-off needs nothing: it calls none of `complete_primordial_launch`'s checks and ends the machine. `complete_primordial_launch` (reached only when the bootstrap is the last Process, never in a WYR1 product) first finishes the owed queue on the primordial root it holds; no Process is resident anywhere then, since all have exited, so every entry is steppable and the loop ends. *Revision 4 (third review R-4): not built.* That function runs on the primordial's own root while its userspace is still mapped, where item 2 forbids a step, and another CPU may still be leaving a child root. With teardown owed it reaches its existing active-lease error instead. It is never reached in a WYR1 product.
7. **A touch frees owed memory first; syscalls refuse** (first review R1, R2; second review C3, R-b, R-d; Mike, 2026-11-14). A page fault refused for `MEMORY_PAGES` quota or for frames, while teardown is owed, takes one teardown step on the faulting Process's root and returns to the faulting instruction, so the fault comes again (a preemption point each time) and a touch ends its job only when nothing is owed. No loop guard remains in the gate since §8.10, so a re-fault is not terminal. A syscall refused for `MEMORY_PAGES` or object quota or for frames, and a `ProcessCreate` or `TaskGroupCreate` that finds its pool full, take one teardown step and then fail exactly as today: one step, never a loop, so no syscall holds the CPU for more than one step for it. Other classes (`WAIT_CLASS`) are untouched. Init, after a job it ended has exited, does not start another job until the jobs group's usage has stopped falling, without blocking its other requests. *Revision 4 (Mike, 2026-11-14: a bounded park):* wyrmsh waits one second for a launch reply, and tearing down a full 512 MiB budget at 2 MiB a step takes about that long under TCG, so the pause is bounded. After reaping a job it ended (classification authorized or task-group teardown), init reads the jobs group's usage and, until a read 20 ms or more later is not lower or 500 ms have passed, reads no new request from any session; peer closes, reaping, parked launches and WAIT replies go on (`system-init/src/job_memory.rs` `Settle`). The fault arm (third review R-3) runs the whole `drain_finalizers` after the fault's session drops, and returns the new outcome `UserPageFaultOutcome::Released`, which the gate treats as a return to the instruction. A fault can be put off for as long as other Processes keep exiting; each retry is preemptible, and the exits are made by holders of launch rights (accepted with item 7's choice).
8. **Shootdown lock S and fairness** (first review R4, R6). No drain site holds S (`finish_address_region_mutation` releases S before its drain), so a retirement's wait for S ends; S's spin services acknowledgements while it waits. A dead job's teardown is paid by others' syscall returns, faults and timer ticks, one step at a time, bounded in total by its size; that latency is measured with the rest of M5's at step 5.
9. **What stays visible.** A Process with teardown owed is EXITED and its waiters are woken as now; its usage falls step by step. Nothing tells userspace that a teardown has finished: probe 15 and init poll the memory topic.
10. **Safety** (checked by both reviews). Between steps the Process is EXITED and quiesced, so every live mutation of its root is refused and no CPU can become resident; the user-pin assertion runs every step; parked calls of the dead Process are settled earlier in the same drain; a step's unmap is one ordinary transaction. Second review Q-a: a step at a family-G safe point or the timer gate selects the dead Process for return validation and restores the current Process before it returns, under P, and §10.8 takes a fresh user root after every safe point, so no cached root crosses it.
11. **Tests.** Host: the queue (`slot_queue.rs`), and a partial-unmap step on a region with several mappings, a handle-held object and an alias, checking lease generations and charges after each step. *Revision 4:* the partial-unmap host test is not built: the step (`unmap_inactive_pieces`) runs only in the live facade, which has no host harness. The guest probes cover it (13 and 15 end jobs holding 64 and 256 MiB and require usage back exactly). Whether step 5 needs a host harness for it is decided in step 5's review. Guest (probe 15): terminate jobs holding 64 MiB and 256 MiB and require the reply within the shell's deadline and usage and free back to their bases; a job whose last Thread exits on its own with a large mapping, on one CPU with nothing else runnable (the idle visit); a job that touches its whole budget right after a 256 MiB kill (item 7); the step-2 stall case three times; the step report's `teardown` steps; `--smp` for S.

**Third design review (Claude Opus 5.5, default effort, 2026-11-14, of revision 3 at Deepwyrm `c9e8f68`, read-only).** C1, C2, R-c, R-e, R-f, R-g, Q-a and Q-b of the second review were found resolved, R-a partly (R-4), C3 not (D-2).

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| D-1 | Medium | Idle-suspend on a blocked Thread's root halts with teardown owed (the BSP timer is one-shot) | Fixed: item 5, `idle_work_remains` and the window |
| D-2 | Medium | Drains at syscall entry, safe points and the reschedule check gave one syscall several steps | Fixed: item 2, the allowance |
| R-1 | Medium | Visits chained inside the idle loop; guards unspecified | Fixed: item 5 |
| R-2 | Medium | The syscall arm repeats the return drain; refusal sites cannot host a step | Fixed: item 2, the return drain is the arm |
| R-3 | Low | The fault arm needs a full drain after the session drops, a new outcome and a bounded frame | Fixed: item 7, `Released`; kernel-check passes |
| R-4 | Low | Item 6's loop cannot progress and may spin holding T | Item 6 not built; unreachable in WYR1 |
| R-5 | Low | The primordial's synchronous teardown is bounded by its quota, not by "boot images" | Taken: the bound is the bootstrap's quota |
| Q-1 | — | The "userspace is gone" predicate | `root_region(primordial)` is `None` (`idle_teardown_visit`, `owed_teardown_step`) |
| Q-2 | — | Should the reaper take the first step on the publisher root? | No: it only queues; the idle visit and the timer gate step |
| Q-3 | — | "Own current Process, requeued" is unreachable | An assertion (item 3) |

**As built (2026-11-14).** Deepwyrm `4da6371`, Wyrmroot `91a22be` (wyrmsh writes its own lines on stdout, Mike's decision: under load its stderr line and stdout prompt reached the console out of order) and the init pause and probes (since committed as Wyrmroot `0f723d2` and `230935e`; the runs below were made before those commits and have not been repeated on them). `kernel-check`: thread stack 247,080 of 393,216 bytes, reaper 173,040 of 196,608. Kernel host tests (1,327) and `xtask clippy` pass. `dev-boot --check` passes on one CPU (longest step 8.2 ms, a map) and with `--smp` (longest 48.9 ms, a fill-in step, which keeps its own size); the step report shows Stops inside a map, a create and commits.

**Second design review (Claude Opus 5.5, default effort, 2026-11-14, of revision 2 at Deepwyrm `d4488b2`, read-only).** Checked sound: the switch from `enter_idle_scheduler`; a second termination of an owed Process; a TaskGroup terminating with owed members; init's handle closes; pool slots.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| C1 | High | The bootstrap exits early in a WYR1 product, so item 5's root belongs to an EXITED Process and item 2's rule forbade the visit | Fixed in design: items 2 and 5 |
| C2 | High | The bootstrap's own teardown would be queued; a step on its root fails, and a step's retirement would tear down the publisher root | Fixed in design: item 1 (never queued), item 3 |
| C3 | Medium | Items 7 and 8 ran steps back to back in one syscall with interrupts off | Fixed in design: item 7, one step then refuse (Mike, 2026-11-14) |
| R-a | Medium | "Finish everything" loops could spin on resident-held entries | Item 6: only `complete_primordial_launch` loops, where none is resident |
| R-b | Medium | Starvation of a retrying allocation; `WAIT_CLASS` included | Item 7: memory and object classes only; faults may wait while others exit (accepted) |
| R-c | Medium | The primordial's userspace freed while the BSP visits its root | Item 5: visits only after it is gone |
| R-d | Low | The cited loop guard no longer exists | Item 7 |
| R-e | Low | Entries keyed by slot only | Item 1 and 3: full key, dropped when stale |
| R-f | Low | Name the idle wrapper in kernel-check | Item 4 |
| R-g | Low | Power-off step pointless | Item 6 |
| Q-a | — | Cached user root across a mid-call drain? | Item 10 |
| Q-b | — | Idle bookkeeping during a visit | Item 5 |

**Design review (Claude Opus 5.5, default effort, 2026-11-14, of revision 1 at Deepwyrm `3dade52`, read-only).** Confirmed sound: nothing can map into or become resident on a queued root; partial unmaps on the quiesced path are valid; coverage pins and parked calls are settled per step; the queue cannot overflow; wait and `EXITED` semantics are unchanged.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| D1 | High | A step needs a Process root, but the idle, rendezvous-stop and `RetirePrimordialToIdle` drains run on the kernel root; dropping a failed entry leaked the root, and not halting while owed spun with interrupts off on one CPU | Fixed in design: items 2, 3 and 5 |
| D2 | Medium | Power-off and the bootstrap's completion count only unexited Processes, so they would run with teardown owed and fail their checks | Fixed in design: item 6 |
| D3 | Low | `complete_primordial_launch`'s child branch was not listed | Fixed in design: item 1 (kept synchronous, end of boot only) |
| R1 | High | Charges and frames held after `EXITED` can end the next job | Fixed in design: item 7 (Mike chose free-then-retry) |
| R2 | Medium | No completion signal; Process and TaskGroup slots held meanwhile | Item 8 (Mike chose finish-then-retry); probes poll (item 10) |
| R3 | Medium | The step's frame on every drain path; reaper-into-idle not bounded by kernel-check | Fixed in design: item 4 |
| R4 | Low | S taken from more places | Item 9 |
| R5 | Low | Each step rebuilds the region | Item 3 |
| R6 | Low | Teardown paid by other Processes | Item 9 (measured at step 5) |
| Q1 | — | Does a mutation session accept an exited current Process? | Moot: item 2 steps only on a live Process's root |
| Q2 | — | Does the drain loop run the stage again; must the retirement split? | Item 4 |
| Q3 | — | Which revalidation failures can occur? | Item 3 |

### 10.11 Step 5: security review of the stage (2026-11-14)

Two independent, read-only reviews by Claude Opus 5.5, each reporting **low** effort, 2026-11-14; findings checked against the code by the coordinator. Kernel: Deepwyrm `e764e51..2604bf5` (`2604bf56bb8b52312a83b0b9c93b4828d470f745`), centred on §10.10 as built. Userspace: Wyrmroot `7986275..e46264e` and wyrmroot-sdk `93de274..56eb579`. No Critical, High or Medium defect was confirmed in either.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| K D-1 | Low | The teardown allowance stayed set when a drain found nothing to step, and an AP's timer gate granted one no drain there used; a later syscall (init's terminate) then stepped, against item 2 | Fixed: Deepwyrm `556601a`. The stage spends the allowance first; a syscall entry ends a leftover one; only the BSP's timer gate grants |
| K D-2 | Low | A step's 2 MiB bounded bytes, not transactions: 64 small mappings made one step 64 transactions in one hold | Fixed: `556601a`, one transaction per step |
| K R-1 | Medium candidate | Finalizing a large on-demand object (`memory/frame_roles/index.rs` `release_index`) frees every committed page in one hold during the cleanup drain; a job that commits its budget through a handle, never maps it and exits causes it. The step report does not time it | Scheduled: step 6 (§10.6), §9 |
| K R-2 | Low | While an entry cannot be stepped the idle BSP polls instead of halting (two root switches and T per pass). No unprivileged way to hold that state was found: queueing needs zero residents | Accepted by Mike, 2026-11-14; step 6's second pass traces APs idling in place |
| K R-3 | Low | With D-1, steps could run on the reaper stack or a successor's root (checked safe) | Closed by D-1's fix |
| W R1 | Medium if reachable | Each reap began a fresh 500 ms settle pause, so reaps one after another could hold requests past wyrmsh's deadline | Fixed: Wyrmroot `2f2329f`, a pause begun during one keeps its end. With 16 sessions polled one per tick, a client's turn can still come about 400 ms after a pause ends: step 6's latency measurement |
| W D2 | Low | The probes' module comment claimed a Stop must be shown inside a create and a commit; only a map is required | Fixed: `2f2329f` (comment). Stops inside creates and commits are shown by the yield-everywhere runs (§10.8) and were seen in both boots below |
| W D3 | Low | Probe 12 checked init's arithmetic against init's own numbers | Fixed: `2f2329f`, WRLJ MEMORY's jobs limit is read from the jobs group. A job group's own limit is still shown only through the over-budget probes |
| S D1 | — | `MAP_FIXED` over a split that finds no slot was reported to return `EEXIST` | Not a defect: a full region refuses for capacity before overlap (`memory/address_region/region.rs`), so the answer is already `ENOMEM`; a test written for it passed without a fix. Its older half stands: `MAP_FIXED` over a partly mapped range fails with `EEXIST`. Scheduled (Mike, 2026-11-14): the `MAP_FIXED` row of root [`TOOLCHAIN_POSIX_LAYER_DESIGN.md`](../../plans/toolchain/TOOLCHAIN_POSIX_LAYER_DESIGN.md) §11, step 3 |
| W R2 | Low | Another job's allocations end a pause early, or its releases keep it to the limit | Accepted by Mike, 2026-11-14: bounded per pause |
| S R3 | Low | An arena run handed out, never touched, freed and reused is zeroed, which commits it | Accepted by Mike, 2026-11-14 |
| S R4 | Low | The arena bookkeeping has no lock | Scheduled: §9, with threads |
| S R5 | Low | An arena's first map gives up on `BAD_ADDRESS` instead of trying a smaller size | Scheduled (Mike, 2026-11-14): root [`TOOLCHAIN_POSIX_LAYER_DESIGN.md`](../../plans/toolchain/TOOLCHAIN_POSIX_LAYER_DESIGN.md) §11, with the next change to the layer's `mmap`, at the latest step 3 |

The reviewer's questions, decided by Mike, 2026-11-14: the fallback jobs limit is a fixed 64 MiB, which can exceed free − reserve on a small machine; it is capped at free − reserve when free is known, in step 6 (what a zero result means for jobs is settled there). When the jobs group cannot be made, jobs go under init's own group at 16 MiB each: accepted, and item 7 now says so. `bin/hello`'s probe modes ship in the production image: accepted until dev-boot has its own image. Whether the SDK run checks `memory-test slots`' exit status is checked in step 6.

The reviewer's answers on teardown cost: a teardown takes one step per 2 MiB of mapped range whether or not its pages were touched, but making that range costs the job as many map steps of its own; others pay for the teardown one step per entry; the Process, TaskGroup, region and object slots stay held meanwhile.

Checked (development tier): kernel host tests, `xtask clippy`, `kernel-check` on Deepwyrm `556601a`; host tests of system-init, launch-proto and xtask, `xtask test fmt` and `clippy` on Wyrmroot `2f2329f`; `dev-boot --check` on one CPU (longest step 7.3 ms, a commit) and `--smp` (35.9 ms, a fill-in) on that pair, run with Wyrmroot's fixes uncommitted. `--sdk` was not run: the SDK did not change. The two kernel fixes have no host test, as the live facade has no host harness (§10.10 item 11).

### 10.12 Step 6: stepped finalization of an on-demand backing: design (2026-11-14)

From the coordinator's read of Deepwyrm `4b4dd5c`; paths are under `kernel/src/`. It answers step-5 review K R-1.

**Today.** The cleanup drain (`drain_cleanup_queue`, T and P held, interrupts off) finalizes a MemoryObject in `PayloadFinalizer::finalize_one` → `MemoryObjectAuthority::take_finalization` → `complete_memory_finalization` → `FrameRoleManager::cancel_object_backing` → `release_index`. That first walks the whole index to check it (`index_count`, 512 reads per node), then frees every node and committed page in one recursion. Its frames are bounded by the object's charge (pages and nodes, §8.4), so by its TaskGroup's limit: 512 MiB is about 131,000 frames in one hold. The registry slot stays `Finalizing` until `complete_payload_finalization`, and `charged_pages` counts a finalizing slot's weight, so the group's usage falls only at the end.

**Design.**
1. **Owed, not done.** In `finalize_one`, an on-demand object whose charged weight is above `FINALIZE_INLINE_FRAMES` (64) is not completed: its `MemoryObjectFinalization` (final release, backing grant, kind) is kept in an owed-finalization queue in `MemoryObjectAuthority`, a FIFO of at most `OBJECTS` entries, and the chain goes on. Its authority slot stays occupied (record and backing kept, marked *releasing*), so the queue is bounded by the slots and a new object cannot take the slot while its frames are still held; every lookup that resolves a record by object id treats a releasing record as absent (the registry slot is already `Finalizing`, so no handle or reference reaches it, and this is defence in depth). Objects at or below the line are finalized in place as today: at most 64 frames and their nodes' reads.
2. **One step.** A new `FrameRoleManager::release_index_step(head, cursor, budget)` frees the index in object-page order from `cursor`: each committed page found is unlinked and freed; an absent entry skips its whole span; when the cursor passes the end of a node's span, that node, now empty, is freed and its parent entry cleared (never the root). It visits at most `FINALIZE_STEP_ENTRIES` (512, matching the 2 MiB teardown step) entries, counting a freed node as one, and returns the new cursor, the frames freed and whether the index below the root is empty. Nothing can commit into a finalizing object (no handle, lease, DMA mapping or lookup remains), so entries behind the cursor stay empty and no full check is needed per step; each entry is still checked against its root and place by the walk, as today.
3. **The charge falls as it goes.** Each step lowers the finalizing slot's weight by the frames it freed, through a new registry helper (checked subtraction, `Finalizing` slots only, the counterpart of §10.9's helper for live ones), so the group's usage falls step by step, as a stepped teardown's does (§10.10), and init's settle (Wyrmroot `0f723d2`) sees it.
4. **Completion.** When the index below the root is empty, the root is freed and `complete_memory_finalization`'s remaining work runs: `complete_payload_finalization`, the authority slot freed, `LIVE_ON_DEMAND_OBJECTS` lowered. The slot's weight is then the root's one frame, which completion clears with the tag.
5. **Where it runs.** One step per `drain_finalizers`, after `release_unmapped_step` and before the owed teardown step, not gated by the teardown allowance: like release-on-unmap's step it needs no particular address space, only T and P and the direct map. Every syscall return, refused fault and BSP timer safe point drains, so a dead job's memory is freed by others' entries one step at a time. With nothing else to run, the idle BSP also steps it: `idle_work_remains` counts owed finalizations, and the idle loop takes the step on the kernel root without the publisher-root switch that teardown needs, keeping the interrupt window (§10.10 item 5) between steps.
6. **Exhaustion.** The fault arm that frees owed memory first (§10.10 item 7, `Exhausted` while owed → a drain → `Released`) also fires while finalization is owed; syscalls still refuse (Mike, 2026-11-14, "faults retry, syscalls refuse").
7. **Timed.** `StepCall::Finalize` in the step report, so dev-boot's `[steps]` lines show the longest finalization step.
8. **Tests (host).** A large on-demand object finalized over several drains: the frames, the weight and the group's usage fall by each step's frames and end at zero, with `check_indexes` whole after every step; a sparse index (one page per leaf node) frees its nodes as the cursor passes them; an object at the inline line finalizes in one drain; a releasing slot is absent to lookups and is not reused before completion; an owed object whose group is gone still completes.

**Design review (2026-11-14).** Independent, read-only, Claude Opus 5.5 at low effort, against `a4cd8b4`; checked against the code by the coordinator.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| D1 | Medium | The primordial terminal teardown (`finish_terminal_teardown`) drains and then proves every registry slot free (`prove_registry_capacity`); an object left owed there fails it | Fixed: that path completes every owed finalization before the proof |
| D2 | Medium | A node's span can end past the object, so a cursor that stops at the object's end never "passes" the last node at each level: nodes leak or the object never completes | Fixed: a node ends at its span's end clamped to the object, so reaching the end frees the whole last path |
| D3 | Low | A step whose budget runs out at a node's end must free that node in the same step, or a later step frees its parent with a child linked | Fixed: node frees cascade upward before the budget is checked; a step may visit up to three entries past its budget |
| D4 | Low | The finalize step runs inside timed steps (family-G drains), and one timing slot per CPU would end the outer step early; `CALL_BITS` holds 8 calls | Fixed: a step already timed on its CPU counts it; `CALL_BITS` is 4 |
| D5 | Low | Item 1 kept the backing grant in two places | Fixed: the queued finalization holds record and grant; the slot is held by the owed entry, which slot allocation checks |
| R1 | Medium | A job that drops a large object and at once makes an eager create or commit in the same budget is refused until enough steps run (faults retry) | Accepted by Mike, 2026-11-14: syscalls refuse |
| R2 | Low/Medium | The inline line (64 frames) did not bound a drain: many sparse objects of 64 frames each read about 24K entries | Fixed: no inline line; every on-demand finalization is owed and the step's budget bounds a drain |
| R3 | Low | One object per drain would hold many slots | Fixed: a step's unspent budget goes on to the next owed object |
| R4 | Low | The fault arm retries while any finalization is owed, though another job's: an over-budget job spins instead of ending | Accepted (Low): bounded by the queue, which every drain shortens; it spends the faulting job's own time |
| R5 | Low | With the BSP running user code that makes no syscalls, steps come one per BSP tick, and init's 500 ms settle can end first | Measured below (`owed-longest-us`) |
| R6 | Low | Without the whole-tree check before freeing, a corrupt index panics partway through instead of before | Accepted (Low): a panic either way |

**As built (revision 2).**
1. *Owed.* `finalize_one` takes the finalization and hands it to `MemoryObjectAuthority::defer_finalization`, which queues every on-demand one (FIFO, `OBJECTS` entries, one per slot) and returns any other kind for completion at once. The record is out of the authority's tables, so every lookup misses it; the owed entry holds a slot, which `validate_backing`'s slot search skips.
2. *Step.* `FrameRoleManager::release_index_step` (D2, D3). `finalize_owed_step` spends `FINALIZE_STEP_ENTRIES` (512) over the queue oldest first, lowering each object's weight by its freed frames through `ObjectRegistry::lower_finalizing_charge_pages` and completing each whose cursor reached its end (`complete_memory_finalization`, which frees the empty root).
3. *Where.* Last in every `drain_finalizers`, after the teardown step and its drain, so a teardown's finalizations share the drain's step. The idle BSP takes one on the kernel root (`idle_finalize_step`), and `idle_work_remains` counts owed finalizations. The fault arm fires for owed finalization too.
4. *Report.* `[steps]` gains `release` and `finalize` calls; per call its longest step, its steps and their total (`call-longest-us`, `call-steps`, `call-total-us`); and `owed-longest-us`, the longest stretch teardown, and finalization, stayed owed without the queue emptying, sampled at each drain.

**Measurements (the rest of step 6).** The step report gains a `Release` call for §10.9's release step (its lease-pool scans, item 8) and a `Finalize` call (item 7). Teardown latency (§10.10 item 8) is the time from a job's termination to its group's usage settling, read by dev-boot from `memory` samples. Probe 14's per-page cost is broken down by step call. Init's worst reply delay after a settle pause (step-5 review W R1) is measured with 16 sessions.

**Measured (2026-11-14, development tier, QEMU TCG, not hardware times).** From the `[steps]` report of `dev-boot --check` on Deepwyrm `0ac2147`, Wyrmroot `e3d06a1`, SDK `56eb579`; the measurement changed from the design above in one way: teardown latency is the kernel's own `owed-longest-us` (the longest stretch the queue stayed non-empty, sampled at each drain), not `memory` samples, which are 0.5 s apart.

| | One CPU | `--smp` (4) | `--sdk` |
|---|---|---|---|
| Longest finalize step | 0.46 ms | 0.88 ms | 0.51 ms |
| Longest release step (§10.9 item 8) | 0.52 ms | 0.86 ms | 1.8 ms |
| Longest teardown step | 5.4 ms | 38.9 ms | 7.7 ms |
| Finalization owed, longest stretch | 0.18 s | 0.90 s | 0.14 s |
| Teardown owed, longest stretch | 0.23 s | 2.47 s | 1.68 s |

- *K R-1 closed.* Before, a 512 MiB object's finalization freed about 131,000 frames in one hold; now no finalize step exceeded 0.9 ms. *(Correction, 2026-11-15, §10.19: that figure covered only the steps the report counted. Over all steps the longest is 0.79 ms on one CPU and up to 2.52 ms with `--smp`, the wait for P included.)*
- *§10.9 item 8 closed.* The release step's lease-pool scans stayed under 2 ms; building the intervals once per step is not needed.
- *§10.10 item 8 measured.* With the probes ending jobs back to back and the hogs running, the teardown queue stayed non-empty up to 2.5 s on four CPUs: a bound on one dead job's wait, not its typical wait. Steps come from others' entries, so the time depends on load, as §10.10 says. The longest teardown step on four CPUs, 38.9 ms, includes waits for P and T inside the timed step; the one-CPU figure (5.4 ms) is the step's own work.
- *Probe 14's per-page cost, closed.* Per call, total over steps (one CPU), each step at most 2 MiB: map 1.2 ms a step (about 2.4 µs a page), unmap 1.6 ms (3.1 µs), protect 1.9 ms (3.8 µs), teardown 1.3 ms (2.5 µs). A 256 MiB eager create takes about 40 ms (zeroing through the direct map) and a 4 MiB map 7 ms, so L6's "44 ms fixed cost" is gone: map, protect and unmap cost page-table work per page. Of the 0.39 s a 256 MiB map takes beside the CPU hogs, its steps hold about 0.16 s; the rest is time given to the hogs between steps (§10.8).
- *Init's reply after a settle pause (step-5 review W R1).* Measured by a host test with 16 sessions waiting through a whole pause: the last answered 875 ms after it began (one session per 25 ms tick), against wyrmsh's 1 s. *Mike (2026-11-14): drain after a pause.* In the tick a pause ends every session takes a turn (Wyrmroot `420b2fb`); the test now has all 16 answered in that tick, about 500 ms after the pause began.

### 10.13 Step 6: second kernel security pass and as built (2026-11-14)

Independent, read-only, Claude Opus 5.5, which reported **low** effort though asked for the second pass at default effort; at Deepwyrm `0ac2147` (`0ac214736b88b54b623d69353bd70425f47cd22a`), covering the four areas §10.11 left (§9) and §10.12's code. Findings checked against the code by the coordinator.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| D-1 | High | A blocking wait leaves its wait control `Pending` until `prepare_suspend`; a remote Stop taken at `settle_dispatched_control` before that reaches the precommit with the continuation suspended, and `retire_idle_for_stop` accepted only `Idle` and `Resuming`: the kernel panicked ("remote stop suspended idle control drifted before precommit"). Seen once in an `--smp` dev-boot (`terminate` of a job mid create-loop); four more passed. Predates M5; every drain's extra work since `0ac2147` widened the window | Fixed: Deepwyrm `56d9081`. The precommit retires a pending suspension too and stages the quantum cancellation `prepare_suspend` would have; host test `a_remote_stop_retires_a_pending_suspension` (fails before the fix) |
| D-2 | Low | A finalize completion re-reads the root's 512 entries (`release_index`) but was charged one: one step could complete about 256 small objects, about 131,000 reads | Fixed: `56d9081`, a completion is charged 512, so a step completes about one object |
| D-3 | Low | `kernel-check` built its call graph from relocations, and a self-call in a function's own section leaves none: `index_free_node`, `index_count_node`, `observe_empty_owned_subtree` and `reclaim_disconnected_subtree` recursed unseen | Fixed: `6215514`. It also finds rel32 calls and jumps to a function's own start, and lists the four, each bounded by four levels. The thread stack bound is unchanged (246,984 of 393,216 bytes) |
| D-4 | Low | Two doc comments sat on the wrong functions after an insertion | Fixed: `56d9081` |
| Q1 | — | Other Stop checkpoints that run with the control `Pending` or `Clear` while the CPU's suspended claim is set | None found beyond `settle_dispatched_control`; the `TerminateCurrent` resume goes to the terminal reaper |
| Q2 | — | The terminal teardown completes owed finalizations, not owed teardowns | Already recorded: §10.10 item 6 (not built, R-4), never reached in a WYR1 product |

The pass's answers on its four areas: (1) stack depth: the new code is iterative with fixed arrays; D-3 was the gap. (2) APs never take teardown or finalize steps (BSP only), and the BSP's polling loops service the rendezvous latch every pass; D-1 is on the syscall path, not in idle. (3) No child AddressRegion can exist at this revision: every region owns its address space and the ABI has no sub-region call; mapping into an exited Process is refused, so nothing re-maps between teardown steps. If sub-regions come, teardown must change with them. (4) Holds of T and P in one drain are each bounded: cleanup pops, one release step (up to 4,096 entries, the largest by structure work), one teardown step (2 MiB), one finalize step (512 entries plus a completion), plus any family-G step the drain runs inside. Nothing found lets a job make one unbounded.

**Step 6 as built.** Deepwyrm `0ac2147` (stepped finalization, the step report), `56d9081` and `6215514` (the pass's fixes); Wyrmroot `e3d06a1` (the fallback jobs limit capped at free − reserve, Mike: a zero limit launches no job, refused as `Capacity`), `4f4d2b6` and `420b2fb` (the reply delay, measured and fixed); the SDK unchanged at `56eb579`. `memory-test slots`' exit status was already checked: `run_sdk` requires `application=0`.

**Checked (development tier).** Kernel host tests (1,341), `xtask clippy`, `format` and `kernel-check` on Deepwyrm `6215514`; Wyrmroot's system-init (139) and xtask tests, `xtask test fmt` and `clippy` on `420b2fb`. `dev-boot --check` on that pair: one CPU passed (longest step 5.3 ms, teardown), `--sdk` passed (26.1 ms, a commit), and `--smp` passed twice and failed once (below).

**Stopped under the stop rule (2026-11-14).** The third `--smp` boot panicked on CPU 3 at shutdown, after the last command: "remote stop released execution ownership before deferred cleanup quiesced" (`arch/x86_64/rendezvous.rs:642`, `commit_prepared_stop_at_safe_point`). The assertion is `deferred_cleanup_is_quiescent` (`primordial.rs`): the cleanup queue empty, rendezvous cleanup staged, the stopped Thread's service state quiescent (no operation owner, wait control clear), no deferred current, and no Running claim of the stopped Thread on that CPU. Which of these failed is not known: the panic does not say. No earlier retained log shows it. It is the third failure of one class, a remote Stop meeting a Thread in the middle of handing itself into or out of a suspension:
1. `f3a/d1h3-normal-01/smp`: a Stop at the precommit while the idle poll's resume was short of its handoff (`Resuming`), fixed then by keeping that state for the precommit to retire.
2. This step's D-1: a Stop at `settle_dispatched_control` while the wait control was still `Pending`, fixed by `56d9081` the same way.
3. This assertion, in the commit after such a precommit, on the first boots with `56d9081`. Whether it follows from (2)'s fix (a pending suspension now reaching a commit whose cleanup expected `prepare_suspend` to have run) is not known.

What they share: the precommit and commit decide from the CPU's suspended claim and its wait control, which `accept`, `prepare_suspend`, the idle poll and the resume each move separately, and each fix so far taught the stop one more intermediate state. No fourth fix is made. The evidence is kept: `.tmp/dev-boot/1794694412071081946` (D-1's panic) and `.tmp/dev-boot/1794695507441309393` (this one), COM1 and COM2 logs. Next, for Mike: a diagnostic build that names the failed condition, repeated `--smp` boots to reproduce it, and an independent design review of the stop and suspension handoff as a whole (every state the control and the claims pass through, and what the stop must do in each) before any fix. M5 does not close while this stands.

**Diagnosis (2026-11-14, Mike: "proceed with the diagnostic build and design review").** Lane `lane/stop-diag` (Deepwyrm `60d965b`, `7fbf0b3`): the quiescence assertion names its failed condition, and while teardown stays owed past 3 s the kernel reports why its steps were skipped. 22 `--smp` boots on it, Wyrmroot `420b2fb`.
- *The shutdown panic did not recur* (0 of 22; 1 of about 30 boots in all). The independent design review (Claude Opus 5.5, low effort, at `7b183ab`) found 56d9081's retire of a `Pending` control consistent with every condition of the commit's check, and its best explanation (about 55%) is outside the wait states: the commit requires the *shared* cleanup queue empty, the stopped CPU releases T for its guard-free CR3 switch between precommit and commit, and holds that return anything but `ReturnToCaller` (`ReturnReady::without_return`) end without draining, though the comment at `primordial.rs:4606` ("design §11.2.12 rule 4") requires every hold to. Both code facts checked by the coordinator. The review also found D-B (Medium): a Stop on a resumed Thread whose operation is not yet settled relies on the initiator having cleaned it; and D-C (Low): Clear with a suspended claim has no precommit case (unreachable today). It proposes one classification of the handoff state with the stop's actions derived from it, four invariants and a host test per state.
- *A second failure, three times in 22 boots: a dead job's teardown owed for over 3 s, up to 6 s,* and once the shell's `terminate` missing wyrmsh's 1 s deadline (`wait` then answered `foreign`). In every report the only skips were "no allowance" (1) and "queue empty" (2); residents were zero. So teardown is not blocked: it is slow. `churn-map` keeps 64 mappings of one 256 MiB object, 16 GiB of mapped range for 256 MiB of budget, and teardown visits mapped range 2 MiB a step (about 8,192 steps), one step per BSP timer allowance, each paid by whoever runs on the BSP, often init. The earlier step-6 run whose usage stayed at 256 MiB for 10 s is the same. This is the third failure of one class (a dead job's teardown cost landing on init: step 2's stall, step 4's deadline, this), so it too is stopped before a fix.

### 10.14 Tearing a dead root down by tables: design (2026-11-14)

*Mike (2026-11-14): drop whole tables.* From the coordinator's read of Deepwyrm `b3d4863`; paths under `kernel/src/`. To be reviewed independently before it is built.

**Today.** `owed_teardown_step` → `unmap_inactive_pieces` runs `AddressRegion::unmap` over the first mapping, at most 2 MiB a step, through a page-table publisher that clears each leaf; the region's transaction releases the removed leases, whose held pins `settle_locally` releases at once (no CPU is resident). When no mapping remains, `retire_owed_root` → `teardown_child_root_under_initiator` → `teardown_empty_child_address_space` proves the whole hierarchy empty (`observe_empty_owned_subtree`, every entry of every table) and reclaims it (`reclaim_disconnected_subtree`) in one hold. Cost: one step per 2 MiB of *mapped range*, touched or not; 16 GiB of range is about 8,192 steps, and the final proof reads every entry of every table in one hold.

**Why leaves need not be cleared.** A dead root that is owed teardown is exited, quiescent and has no resident CPU (`owed_teardown_step` checks all three). PCID and global pages are off (`mm/activation.rs`, DW0-C2), so a CR3 load flushes every user translation and paging-structure entry: no CPU can walk this root or hold anything cached from it, which is the argument today's `settle_locally` already rests on. A leaf maps a frame owned by a MemoryObject, never by the table; the object's frames are freed only through its leases' and handles' releases (finalization §10.12, release on unmap §10.9). So once the region's records and leases are released, the table frames can be freed with their leaf entries unread: a stale leaf in a table no CPU can walk is inert, whatever later happens to the frame it names.

**Design.**
1. **Leases first, by mapping.** A new quiesced-teardown operation on the region removes one whole mapping per step (not 2 MiB of it) through the same transaction as `unmap` — the same lease replacement, §10.9 removed-translation hulls and coverage pins, and `MappingFinalReleases` settled locally — with a *detached* publisher that writes no leaf, allocates no table and reclaims none. Its cost is the transaction's bookkeeping, independent of the mapping's size. A region holds at most its mapping slots (64 for jobs), so this phase is at most that many steps.
2. **Then tables, by count.** With no mapping left, a stepped reclaim frees the root's user-half tables bottom-up, at most `TEARDOWN_STEP_TABLES` (64) per step, from a cursor over the PML4's user entries: a PT is freed without reading its entries; a PD or PDPT is read (512 entries) to find its children, freed when its last child is, and its parent entry cleared, as `release_index_step` does for the on-demand index (§10.12). The frame-role checks each table frame's role, owner and level as `reclaim_disconnected_subtree` does. Tables' charges, if any, fall as they are freed (to confirm in review: how a job's tables are charged).
3. **Then the root.** With the user half empty, `teardown_empty_child_address_space`'s proof reads only the PML4's user entries, all zero, and frees it as today.
4. **Where.** Unchanged: the owed-teardown step, its allowance and its places (§10.10), its 2 MiB `FAMILY_G_STEP_BYTES` replaced by "one mapping" in phase 1 and 64 tables in phase 2. The synchronous paths that stay synchronous (the bootstrap's, boot) are unchanged.
5. **Tests (host).** A root with large eager mappings (and aliases of one object) torn down: the number of steps is the mappings plus tables/64, not range/2 MiB; every lease released and pin settled; every table frame freed once and the role table whole after each step; the object's frames freed only when its last lease goes; a partially torn root resumed from its cursor; a PT whose leaves are still present freed without being read.

**Questions for review.** Whether any code reads or validates leaf entries of a table it frees (role checks, the journal, `check_invariants`); whether the detached transaction keeps every §10.9 invariant when the leaves stay in place until phase 2; whether a dead root can be the publisher root or be selected for return validation during phase 2; how table charges work.

**Review of §10.14 (2026-11-14).** Independent, read-only, Claude Opus 5.5 at low effort, against `d92ead3`; checked by the coordinator. The core argument was confirmed: PCID and global pages are refused at activation and the publisher refuses a global leaf; residency is entered before a CR3 load and cleared only after the switch-away flush, the stop path's guard-free window included; a freed table frame is zeroed before any reuse; nothing reads a dead root's leaves after phase 1 except phase 3's proof; a whole-mapping transaction costs the same at any size (`rebuild`, `prepare_replace` and `commit` have no per-page work); the bootstrap root is unaffected.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| D-1 | Medium | No frame-role operation frees one table of a live hierarchy: `reclaim_preflighted_table` needs an `EmptyTableHierarchyGrant`, which only a proof of empty tables gives. Phase 2 needs a new per-table reclaim that lowers the root's `tables` count, refuses a table with child records (none are counted per table today) and checks owner, level and parent | Revision 2, item 2 |
| D-2 | Medium | The residency gate stays open until phase 3, so phases 1–2 rest on a residents read in another P hold; a wrong resident would walk freed, reused table frames | Revision 2, item 0 |
| D-3 | Medium | A publisher that writes no leaf breaks `AddressSpacePublisher`'s contract (publish exactly `after`); the synchronous bootstrap path shares `unmap_inactive_pieces(step: None)` | Revision 2, item 1 |
| D-4 | Low | A synchronous teardown of a root left by a detached phase 1 would fail its proof and panic; unreachable today | Revision 2, item 4: asserted |
| D-5 | Low | Table charges do not fall per table: fault- and fill-in-built tables are in the Process's weight, eager-map tables are uncharged, and the weight goes at Process finalization | Revision 2, item 2: phase 2 touches no charge |
| R-1 | Low | Counting tables does not bound reads: each PD or PDPT scanned costs 512 | Revision 2, item 2: entries read are counted; the cursor is rebuilt from the tables each step |
| R-2 | Low | §8.4's bound on uncharged eager-map tables (1/512 of backing) does not hold with aliases: 64 aliases make it 1/8, about 64 MiB of tables for a 512 MiB budget | Accepted (Low): bounded by mapping slots, and phase 2 frees them in about 256 steps where today takes about 8,192 |
| R-3 | Low | A large leaf in a PD must be refused, not read as a table | Revision 2, item 2, with a test |
| R-4 | Low | `reserve_teardown` is one global slot | Revision 2, item 2: each step takes and drops it in its own hold, with the `pins_hold_any` check |

**Revision 2 (supersedes items 1–4 above).**
0. **Retiring.** At its first step a queued root's binding moves one way into a retiring state in which `AddressSpaceCoherency::enter` is refused; every step re-reads residents in the same P hold as its work and requires zero.
1. **Leases first, by mapping, through a sealed teardown publisher.** A distinct type, not an `AddressSpacePublisher` that skips writes: constructible only from a quiescence proof, for an owned (never the primordial) binding in the retiring state. The region removes one whole mapping per step through the same transaction and settles its releases locally. `unmap_inactive_pieces(step: None)` (the synchronous bootstrap path) keeps the clearing publisher.
2. **Then tables.** A new unsafe frame-role operation frees one user table of a retiring hierarchy: it checks role, owner, level and parent, refuses a table that still has child records, lowers the root's `tables`, and is called bottom-up. Each step rebuilds its cursor from the tables (the first non-zero PML4 user entry, then the first non-zero PDPT and PD entry below it), frees PTs without reading them, reads PDs and PDPTs, refuses a large leaf, and stops after 512 entries read or 64 tables freed, whichever comes first. It takes and drops the pin reservation in its own hold. Charges are untouched: tables' usage falls at Process finalization, as today.
3. **Then the root,** whose proof now reads only the PML4's user entries.
4. **A queued root is torn down only by steps;** a synchronous teardown of a retiring root is refused by an assertion.
5. **Logic placement and tests.** Phase 2 lives in `AddressSpaceRootBindings` and `FrameRoleManager`, which have host fixtures. Tests: the per-table reclaim refuses live children and wrong owner, level, parent or the PML4, and brings `tables` to zero, after which the empty-hierarchy proof passes with none observed; a counting page-table target shows a PT freed without being read and each step's reads bounded; a freed PT with leaves, reused as a candidate, reads zero; the teardown publisher cannot be built for the primordial binding or with residents, and `enter` is refused once retiring; a synchronous teardown of a retiring root fails closed; the Process's weight is unchanged across phase 2; a large leaf in a PD is refused.

**Progress rule (amends revision 2, item 2; from the coordinator's read-only pass, 2026-11-14, recorded on Mike's go-ahead; not independently reviewed).** As item 2 is written a step can end without freeing anything. Rebuilding the cursor reads entries, those reads count against the step's 512, and reaching the first table can take up to 256 (PML4 user entries) + 512 (PDPT) + 512 (PD) = 1,280 of them. A root whose lowest remaining mapping sits high in its tables, a stack near the top of the user half for one, spends the budget on the descent; the next step rebuilds the same cursor and does the same, so the root is never retired and the queue never empties. The rule: **a step always frees at least one table.** The 512-entry bound ends a step only after its first free. The descent either reaches a PT, which is freed unread, or finds a PD or PDPT with no child, which is freed itself, so the first free comes within 1,280 reads and no step reads more than that before it, whatever the job mapped. No cursor is kept between steps. Host test: a root whose only mapping is at the last PML4 user entry, last PDPT entry and last PD entry is torn down in a bounded number of steps, each freeing at least one table and none reading more than the bound.

**As built (2026-11-15, M5 step 7).** Deepwyrm `c1537d7` (`c1537d71fa4476fca193b83fba29e306fc5a85b8`), written by a worker (Claude Opus 5.5) in lane `lane/m5s7-teardown` from `33cc63b`, reviewed by the coordinator and merged as `fdaa5a4` (main had moved by a plan-only commit; the kernel sources are `c1537d7`'s).

0. *Retiring.* `AddressSpaceCoherency` gains a one-way `retiring` flag: `begin_retiring` requires zero residents and an idle phase under the coherency lock, and after it `enter` and `prepare_mutation` are refused. The bindings refuse it for the primordial root. Each step's residents read, the move into retiring, the pin check and the work share one P hold (`retiring_teardown_step`).
1. *Mappings.* `AddressRegion::remove_mapping_detached` runs `unmap`'s transaction through a private publication seam whose detached side publishes nothing. `RetiringRootPublisher` (a sealed `DetachedTeardown`, not an `AddressSpacePublisher`) is built only from the Process's own quiescence proof for an owned, retiring binding with no resident, and borrows the bindings. The synchronous path keeps the clearing publisher.
2. *Tables.* `FrameRoleManager::check_retiring_table` and the unsafe `reclaim_retiring_table`; `AddressSpaceRootBindings::teardown_tables_step` (`activation/retiring_root.rs`) rebuilds its path from the PML4 each step, frees page tables unread, reads PDs and PDPTs, clears each freed table's parent entry and refuses a large leaf. It stops once it has freed a table and has freed 64 or read 512 entries, so the first free comes within 1,280 reads (the progress rule).
3. *The root.* For a retiring root the proof reads only the PML4's user entries.
4. *Steps only.* The synchronous teardown asserts its root is not retiring, and `root_for_process` refuses a retiring root.

*Deviations and choices.* A table's count of direct children reuses `RoleSlot.tables` (on a PML4 it still counts every table below), so `reclaim_preflighted_table` lowers the parent's count too when the parent is still live. A step that finds no mapping and no table retires the root, so a root takes mappings + table steps + 1. Phase 1 takes mappings in slot order. Within a step the walk continues from its place; nothing is kept between steps. A step refused for a resident now counts in `call-steps teardown`. Where steps run is unchanged (§10.10 item 2).

*Tests (host), ten.* The per-table reclaim's refusals and bottom-up frees; the retiring state's refusals; one transaction per whole mapping with aliases; a page table freed with its leaves reads zero when reused; page tables freed unread with each step bounded (102 tables in 4 steps); the progress rule's root (one mapping at the last entry of each level: 3 steps, 1,280 reads at most); a large leaf refused; who may get a teardown publisher; a synchronous teardown of a retiring root fails closed; the Process's weight unchanged. The carrier's wiring has no host harness: boots only.

**Checked (development tier).** By the coordinator at `c1537d7`: kernel host tests (1,364), `xtask clippy`, `kernel-check` (thread stack 232,952 of 393,216 bytes, reaper 173,040 of 196,608) and `fmt`. Boots by the worker, Wyrmroot `420b2fb`, QEMU TCG. Teardown owed, longest stretch:

| | `b9095c5` | `c1537d7` |
|---|---|---|
| One CPU | 0.23 to 0.26 s | 0.063 s |
| `--smp` | 1.2 to 5.2 s (6.9 s seen at `eb1bd36`) | 0.056 to 0.22 s |

No `wait … status=foreign` in 41 `--smp` boots of the change. Of the 21 at `c1537d7` itself, 18 passed, 2 failed dev-boot's check that a Stop landed inside a map, and 1 panicked.

- *The map check is the probe's gap, not the kernel's.* It counts a `churn-map` kill only as a Stop between two map steps or as an ended parked map call. A diagnostic build (lane `lane/m5s7-teardown-diag`, `69b450b`, not integrated; 20 boots) showed kills also land at a call's first safe point and between two calls, which nothing counts; that happens to the other churn jobs at the baseline too. 2 uncounted in 41 against 0 in 30 baseline boots is within chance, and the first six boots' pattern did not repeat. Which uncounted point the two failures hit was not caught. *Scheduled (§9): the probe kills `churn-map` more than once.*
- *The panic is R2, live.* `.tmp/dev-boot/1794720719145830826`, CPU 1, during a `terminate`: "remote stop precommit cannot classify its handoff (a prepared switch's outgoing Thread, its destination already running)". The first live sighting of §10.15's audit R2, older than this change and owned by §10.16.

### 10.15 No hold ends with the shared cleanup queue non-empty: design (2026-11-14)

*Mike (2026-11-14): fix by design.* Answers §10.13's shutdown panic (unconfirmed, review D-A) and the review's D-B and D-C. To be reviewed independently before it is built.

**The rule today.** A remote Stop's commit asserts the *shared* cleanup queue empty (`deferred_cleanup_is_quiescent`), and design §11.2.12 rule 4 (`primordial.rs:4606`) says every hold that releases T must leave it so. `ready_to_return` drains only for `ReturnToCaller` (`ReturnReady::without_return`); `TerminateCurrent`, `CompleteRemoteStop`, `ServiceRendezvous`, `SuspendCurrent` and `YieldCurrent` return without a drain, and other holds (faults, timer and idle paths, the reaper, the stop's own precommit and commit) end wherever they end. Only `TerminateCurrent` has a stated reason: its releases may finalize what the CPU still runs on, so the terminal handoff drains after its deferred reclaim.

**Design.**
1. **One way to end a hold.** Every release of the runtime authority T goes through one function that, before releasing, drains the shared cleanup queue (`drain_finalizers`) unless the hold is one that may not drain, and then asserts it empty. The runtime guard's release is made the only way out, so a new path cannot skip it.
2. **Holds that may not drain stage privately.** A hold that ends in `TerminateCurrent` (and any other the review finds unsafe to drain) moves whatever it pushed into a per-CPU outbox, which only that CPU's next drain empties into the shared queue, so the shared queue is still empty when T is released. The terminal handoff's first hold drains the outbox with the deferred reclaim, as today.
3. **The stop's commit checks what is its own.** `deferred_cleanup_is_quiescent` keeps its local conditions and keeps "shared queue empty", which items 1–2 now make true by construction; the staged rendezvous cleanup is unchanged.
4. **The handoff, classified once (review §5b).** In the precommit, one function reads the CPU's suspended and Running claims, `physically_executing`, the wait control and the stopped Thread's F-service operation owner, and returns the handoff state (running; pending without or with a replacement; idle; switch prepared; resuming; resumed with its operation unsettled) or panics naming the fields. The stop's actions (which claim to retire, where the quantum ticket comes from, whether to retire the control, and whether to transfer service cleanup — whenever an operation owner exists, in both branches, closing D-B) are a function of that state. Clear with a suspended claim (D-C) is classified, not refused.
5. **Tests (host).** Item 4's function over every state, driven through the `f_services` fixture (accept, `prepare_suspend` to Idle or Switch, the idle poll to Resuming, `finish_idle_resume` with the operation present): after the stop, no operation owner, a clear control, the queue entry removed and the ledger complete, one quantum ticket. Items 1–2 as a pure function over the queue and the outbox: a hold that pushes and ends is drained or staged, never left in the shared queue. The live interleavings (the guard-free CR3 window, IPI timing) are covered only by `--smp` boots; the assertion in item 1 makes a violation fail at the hold that caused it rather than at a later stop's commit.

**Review of §10.15 (2026-11-14).** Independent, read-only, Claude Opus 5.5 at low effort, against `d92ead3`; checked by the coordinator. It confirms the direction and finds the rule broken today in two places the design did not name.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| C1 | High | A resumed wait returns to user mode without a drain: the stationary `resume_suspended` absorbs the wait's releases into the shared queue and the facade drops the guard; `authorize_return` does not drain. Against `ReturnReady`'s contract and rule 4; the most frequent such hold, at shutdown especially | Revision 2, item 1 names it |
| C2 | Medium | The remote-termination initiator's holds (the `CompleteRemoteStop` dispatch hold, the exception path's `Retry`, `Immediate` and `Remote`) end with the target's releases in the shared queue while T is released to await the stops; that they finalize after the acknowledgements is an accident of the first stop staging the whole queue | Revision 2, item 2 |
| D1 | Medium | Item 1's `drain_finalizers` would add family-G steps (teardown, release, finalize) to every safe-point hold, including the stop's prepare hold with a root-switch flight open | Revision 2, item 1: only the cleanup queue |
| D2 | Medium | Draining the initiator's holds would finalize the dead Process's handles before the stops are acknowledged, reversing today's order | Revision 2, item 2: they stage privately |
| D3 | Low | Staging should take only the stopped CPU's own pushes, and a CPU's outbox at its own precommit should be named | Revision 2, item 3 |
| — | — | The F-services cleanup queue needs the same rule, or a precommit's `absorb` can take another CPU's releases | Revision 2, item 1 |
| — | — | Enforcement: the runtime guard's `Drop` cannot drain (no carrier access); 80 lock sites, many ending early | Revision 2, item 1 |
| — | — | Item 4's state list lacks: an idle poll that returned `Switch` (unreachable), Running with a parked call, a terminal-owned continuation; the transfer must test the stopped Thread's own operation owner, not the global `service_state_is_quiescent` | Revision 2, item 4 |
| Q2 | Low | Overlapping stops can delay staged cleanup's finalization without bound (pre-existing) | Accepted (Low): finalization only, each stop bounded |
| Q3 | — | `settle_ended_parked_calls` may settle the record of an exited Thread still mid-yield on another CPU (pre-existing); `resume_parked_call` on a missing record unchecked | To be checked in this step before building |

**Revision 2 (supersedes items 1–4 above).**
1. **Every hold ends drained of the cleanup queue, not the steps.** One hold-end function on the carrier runs `drain_cleanup_queue` only (its cascade and deferred-interrupt retry; no teardown, release or finalize step) and then asserts the shared cleanup queue and the F-services queue empty. The resume hold (C1), the `SuspendCurrent`, `YieldCurrent` and `ServiceRendezvous` dispatch holds and every other hold that pushes end through it. The runtime guard's `Drop` asserts both queues empty as a backstop (a trait bound on the guarded state), so a path that skips the function fails at the hold that caused it.
2. **Holds that must not finalize yet stage privately.** `TerminateCurrent` holds, the remote-termination initiator's prepare hold and the exception path's `Retry`, `Immediate` and `Remote` holds move their pushes into a per-CPU outbox. The terminal handoff's first hold, and the termination's completion hold, drain it, preserving finalize-after-acknowledgement on purpose.
3. **The stop stages what is its own.** With items 1–2 the shared queue is empty at every hold end, so `stage_rendezvous_cleanup` takes only the stopped CPU's pushes. A non-empty outbox on the stopped CPU at its precommit is classified and panics with its fields (no reachable case found: a Stop never targets an exited Thread).
4. **The handoff, classified once,** as before, with the states added (idle poll returned `Switch`, Running with a parked call, terminal-owned continuation: the first two classified, the last a panic naming fields) and the transfer decided by the stopped Thread's own operation owner.
5. **Tests (host),** as before, plus: a resume hold whose wait completion pushes leaves both queues empty; initiator holds' releases finalize only after the acknowledgements; a precommit stages only its own CPU's pushes; the guard's backstop fires on an undrained hold; the transfer predicate is per Thread.

**As built (2026-11-14, M5 step 7).** Deepwyrm `f04ea04`, `bc9c5de`, `0757d11` and `b9095c5` (head `b9095c5da6f45cd3e303bedca159a9d9173f8561`), written by a worker (Claude Opus 5.5) in lane `lane/m5s7-holds` from `b3a78bf`, reviewed by the coordinator and integrated by fast-forward. `e7df793` and `4959a54` are a Q3 fix that `2f64b36` undoes; together they change no code, and their messages describe a defect that does not exist.

*Q3, checked first: neither half is a defect.* A drain can settle the parked record of an exited Thread still mid-yield on another CPU, but the record holds only a create's backing allocation and its quota reservation, and that CPU's next safe point sees the Stop before `resume_parked_call` takes a record. A missing record there panics (it is checked) and cannot be reached: both publishers (the termination dispatch and `terminate_exception_with_remote_stops`) publish the Stop inside the preparation's hold, so every later hold sees it.

*The cause of §10.13's third failure, found by item 4.* When the idle poll resumes the same Thread, `schedule_from_idle_on` clears the scheduler's suspended claim and leaves a Running one at once (`task/scheduler.rs`, `ResumeCurrent`), while the wait control stays `Resuming` until the resume's handoff hold. A Stop taken at the resume's safe point reached the precommit on its Running branch, which retired no control, and the commit's quiescence check failed with "remote stop released execution ownership before deferred cleanup quiesced". The Running branch now retires a `Resuming` control. From the code and a host test that reaches the state through the real scheduler; not reproduced live. The design review's explanation (the shared queue, about 55%) was not it, though its C1 and C2 were real.

1. *Hold end.* `end_hold(HoldEnd)` on the carrier: it absorbs the F-service queue, then `Drain` pops the cleanup queue only, `Stage` moves it into this CPU's outbox, and `Return` moves the outbox back and runs the full `drain_finalizers`, as a syscall return did; then both queues are asserted empty. The decisions and queue moves are in `syscall/hold_end.rs`, which the host builds. The runtime guard's `Drop` checks both queues through a `HoldEndCheck` bound on the guarded value and panics naming where the guard was taken. Routed with `Drain`: `ready_to_return` for `SuspendCurrent`, `YieldCurrent` and `ServiceRendezvous`; the resume hold (C1); each of the terminal reaper's holds (`0757d11`, found by the backstop on the first `--smp` boots). With `Return`: every `ReturnToCaller`, and the terminal handoff's first drain.
2. *Outbox.* `CleanupOutboxes`, one store tagged by CPU, sized by the registry. Staged: `TerminateCurrent` results, the initiator's prepare hold and the ProcessExit Retry hold, and the exception path's Retry, Immediate, Remote and completion holds. An initiator whose own completion returns `TerminateCurrent` stages again, and the terminal handoff's first hold drains it.
3. *The stop stages its own.* `stage_rendezvous_cleanup` is unchanged: the shared queue at a precommit now holds only that hold's pushes. A staged outbox at a precommit panics with its fields; the audit found a reachable case (D1 below).
4. *Classification.* `syscall/stop_handoff.rs`, `classify_stop_handoff`: Running, Running with a parked call, resumed with its operation unsettled, Pending with or without a replacement, Idle, Resuming. It panics naming the facts for a terminal-owned continuation, a staged outbox, an ambiguous owner, both claims being the Stop's, a Running claim with a Pending or Idle control, and a prepared switch (Clear with a suspended claim). The control is retired whenever it is not Clear, and the Thread's own operation is moved out whenever it has one, on either branch (D-B).
5. *Tests (host).* `hold_end`: the control table; a pushing hold ends drained or staged; initiator releases finalize only after the acknowledgements; a terminating initiator keeps them for the terminal handoff; outboxes keep other CPUs' releases in order. The guard's backstop fires on an undrained hold and names it. `stop_handoff`: every state with its actions, the per-Thread transfer predicate, the panics. `a_remote_stop_settles_every_handoff_state` drives a wait through the `f_services` fixture to each state and applies the stop. No host harness reaches the carrier's own routing, the trampoline's order or the guard-free CR3 window: boots only.

*Deviations from revision 2.* `end_hold` absorbs the F-service queue instead of only asserting it empty. A returning hold keeps the full drain with its steps. The reaper's later holds pop the cleanup queue while a root-switch flight may be open (the audit found the queue is empty there). Resuming is met on the Running branch. **Clear with a suspended claim is refused, not classified** (R2 below), against revision 2 item 4 and the step-6 review's D-C.

**Audit of §10.15 as built (2026-11-14).** Independent, read-only, Claude Opus 5.5, which reported low effort, at `0757d11cb29804be2427734fcd9bd9b28853cdfa`; checked by the coordinator. It enumerated every acquisition of T (all in `primordial.rs`) and found none that can push a release and end outside a hold end, and it confirmed the ordering: outboxes are released only on their own CPU, and no hold between an initiator's Stage and its completion returns to a caller.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| D1 | High (panic; needs two Threads of one Process on different CPUs, which jobs cannot have today) | An initiator can be stopped between its prepare hold and its completion: `settle_dispatched_control` (`arch/x86_64/syscall/live.rs`) polls for a Stop before `complete_remote_stop`, and `terminal_stop_plan` does not ask whether the target CPU owns a pending termination. The precommit then panics on the staged outbox. Older than this step: before it the termination was never completed and its target's releases were swept before the acknowledgements | Scheduled: §10.16. The coordinator's first fix (complete, then take the Stop) was checked by the worker and rejected: a completion whose initiator's own Process was exited meanwhile trips "Process terminal control and deferred current ownership diverged" (`syscall/adapters.rs`) |
| R2 | High if reached (unsound) | Revision 2 classified Clear with a suspended claim as a prepared switch and let the stop proceed. It is reachable: after a preemption, yield or wait switch the destination's first safe point checks for a Stop before `complete_physical_switch_handoff`, with the outgoing Thread's suspended claim and `last_scheduled` still in place. The reaper would then resume the destination from the continuation it saved when it last switched out, which its run since has overwritten | Refused again by a named panic (`b9095c5`), as before this step. Scheduled: §10.16 |
| R3 | Medium | The exception path's Retry loop spins without polling the mailbox; a Stop published meanwhile is never acknowledged, and its initiator waits for it | Scheduled: §10.16. Not built, not tested |
| R1 | Low | The classification was passed `running = !was_suspended`, so three of its arms could not fire | Fixed: `b9095c5`, the precommit passes the Running claim compared with the Stop's on its own |
| R4 | Low | Three comments described a protocol the code does not have | Fixed: `b9095c5` |
| — | — | A completion returning `TerminateCurrent` while another initiator's Stop for the same Thread is pending would leave that Stop unacknowledged; not traced | Scheduled: §10.16 item 5 |

**Checked (development tier).** By the coordinator at `b9095c5`: kernel host tests (1,354), `xtask clippy`, `kernel-check` and `fmt`, all passing. At `0757d11` the lint ratchet failed (a wildcard arm in a test helper), which the worker's first report had as clean; fixed in `b9095c5`. Boots with Wyrmroot `420b2fb`, QEMU TCG: the coordinator's at `0757d11`, 3 of 3 on one CPU and 9 of 10 `--smp`; the worker's at `0757d11`, 1 and 6, and at `b9095c5`, 1 and 5 (`.tmp/dev-boot/1794716978157368182`, `…7043475692055`, `…7101758909277`, `…7163087041953`, `…7225468264057`, `…7287338205438`). No kernel panic in any. The one failure (`.tmp/dev-boot/1794716254908812197`) was `wait job=10 status=foreign`, §10.13's teardown-rate failure, which §10.14 owns. The shutdown panic appeared about once in 30 boots, so 21 clean `--smp` boots do not prove it gone, and none of D1, R2 or R3 was forced. The first five `--smp` boots of `f04ea04` stopped at the backstop (`.tmp/dev-boot/1794713476956809828` and four more; named in `1794714761951081410`). Step times were not re-measured: an unrelated job loaded the host, and three one-CPU boots of the baseline `b3a78bf` showed longest steps of 41 to 88 ms, as the lane did.

### 10.16 A Stop is published only to a CPU that can take it: design (2026-11-14)

From the coordinator, after the audit above. Not built; to be reviewed independently and decided by Mike. It answers D1, R2, R3 and the untraced case.

**What the three share.** Each is a state in which the stopped CPU cannot safely take a Stop, and each was found by the stopped side meeting it. §10.13's three failures were the same class, and each fix taught the precommit one more state. The kernel already has the other answer for one such state: `terminal_stop_plan` refuses to publish (`Err`, which the initiator's dispatch returns as `Retry`) when the target CPU has a root-switch flight open, when its `last_scheduled` is not the claim's Thread, or when it has no active root. The initiator releases T, polls its own mailbox and tries again.

**Design.**
1. **Stoppable is decided at publication, by one function.** A pure function over the target CPU's facts, read under T in `terminal_stop_plan`, says whether a Stop may be published to it. It keeps the three refusals above and adds two:
   - *the CPU owns a pending remote termination* (D1): a per-CPU fact under T, set in the prepare hold that stages and publishes, cleared in its completion hold;
   - *the CPU has a prepared switch that may have executed* (R2): its suspended claim is the target's while its Running claim is another Thread's and its wait control is not `Pending`. `Pending` means the block committed and `prepare_suspend` has not run, so the outgoing Thread still executes and the replacement is unentered, which the stop handles today. The same test guards the plan's "physical and logical both terminal" branch, which assumes an unentered replacement.
2. **No transition into an unstoppable state crosses a published Stop.** Every hold that moves a CPU into one (the termination dispatch, a preemption's or yield's switch preparation, `prepare_suspend`) checks the mailbox under T first and services a Stop instead. The dispatch does; the review confirms the others or the build adds the check.
3. **The retry ends without the initiator.** A pending termination ends when its targets acknowledge, and wait edges point backwards in T order, so there is no cycle (the worker's check (a)). A prepared switch ends at the destination's handoff hold. A Retry hold pushes nothing, so an initiator stopped while it retries has an empty outbox.
4. **The exception path's Retry loop polls** (R3), as the syscall loop does. On a Stop the excepting Thread is being ended by another termination: it services the Stop, and its own termination is dropped.
5. **The stopped side keeps its panics.** A staged outbox and a prepared switch at a precommit become invariants that item 1 upholds, and their comments say so. With item 1, no Stop is published to a CPU between its prepare and completion holds, and a completion that returns `TerminateCurrent` retires the Thread's Running claim in the same hold that clears the pending fact, so no later Stop can name it: the untraced case is closed if the review confirms that.
6. **Tests (host).** The function over each fact. Through the fixture: a termination whose target CPU is in each unstoppable state returns `Retry` and publishes nothing, and succeeds once the state ends; a prepared switch reached through a preemption or a yield, if the fixture can, not only a wait. No host harness reaches the exception loop or the trampoline: boots only, said as such.

**Questions for review.** Item 2 for every transition, with file and line. Whether a target that preempts or yields often can starve an initiator's retries. Whether reading another CPU's wait control and claims at publication is coherent (what else moves them, and under which lock). Whether a `Pending` control with a replacement can outlast the physical switch. What the exception path must restore when it drops its own termination for a Stop. Whether refusing at publication leaves any state the stop still meets unclassified.

**Review of §10.16 (2026-11-14).** Independent, read-only, Claude Opus 5.5, which reported low effort, at `33cc63bccde20b4735696453cdb8349b2b64c197`; DD2's code facts and Wyrmroot's handling of `WOULD_BLOCK` checked by the coordinator. It confirms refusal as the mechanism for D1 (completing first is ruled out by the recorded assertion; carrying the termination through the stop teaches the stop one more state) and finds that refusal alone does not close R2.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| DD1 | High | Item 2 is false for every transition but the termination dispatch. `prepare_preemption`, `prepare_suspend`, the idle poll's switch and the exception path's prepare hold do not check the mailbox under T; their callers check only before taking T. So a Stop published while the CPU was stoppable is crossed by the switch that follows, and the precommit meets the prepared switch: this is R2, and item 1 cannot prevent it | Revision 2, item 2: the check is added in each hold |
| DD2 | High; reachable by a single-Thread job | A Stop met at the exception path's first safe point: `terminate_exception_with_remote_stops` returns, and both callers go on to `terminate_current`, which panics ("terminal handoff retained a scheduler-current Thread") with the Stop unacknowledged. A job that takes an unhandled exception or a resource fault while init terminates it can reach it; no poll sits between an unserved page fault and the exception. Older than this step | Revision 2, item 4 |
| DD3 | Medium | Item 4's poll must be a check under T at the top of each iteration's hold, before the preparation, and the exception path must set and clear the pending fact. Without the first, the exception path publishes its own Stops over another initiator's (the untraced case); with the new refusal and without it, two CPUs deadlock until the await's 20,000,000 spins end in a halt | Revision 2, items 1 and 4 |
| DD4 | Medium; needs three CPUs | The predicate left out the mailbox. A stopped CPU moves on to its next Thread before the initiator reclaims its mailbox (`await_remote_stop_permits` reclaims in CPU order), so a second termination of that Thread passes the plan and panics on `Busy` ("remote-stop publication failed") | Revision 2, item 1 |
| DD5 | Low | Only ProcessExit and the exception path turn the plan's `Err` into a retry. ProcessTerminate, TaskGroupTerminate and ThreadTerminate return `DW_STATUS_WOULD_BLOCK` to userspace, and Wyrmroot's `terminate_task_group` does not retry it (coordinator's check). More refusals mean more of them | Revision 2, item 3: for Mike |
| — | — | The R2 test must read the Running claim unfiltered (the plan filters it to terminal Threads), and "suspended is the target's and the control is Clear" matches the precommit's panic exactly. The "both terminal" branch needs the same guard, or it retires the Running claim of a destination already executing | Revision 2, item 1 |
| — | — | Dropping an exception's own termination for a Stop changes what a fault means: under a ThreadTerminate's Stop, a fault that would have ended the whole Process ends only that Thread | Revision 2, item 4: recorded |
| — | Low | The ProcessExit and exception loops have no bound; starvation is probabilistic only (T is a ticket lock and each window ends at a hold of the target's own) | Accepted (Low) |
| — | — | Not settled: whether a plan can target a CPU whose continuation a terminal handoff owns (`deferred_current`) | Revision 2, item 1 refuses it |
| — | — | Suggested defence in depth: the precommit compares the bound kernel stack with the claim's stack instead of trusting `physically_executing`, which is stale in the R2 window | Not taken: items 1–2 make the state unreachable and the named panic stays |

**Revision 2 (supersedes items 1–5 above). Approved by Mike, 2026-11-15, with item 3 as recommended: the kernel retries.**
1. **Stoppable, decided at publication by one pure function** over the target CPU's facts, all read under T. It refuses a CPU that: has a root-switch flight open, a `last_scheduled` other than the claim's Thread, or no active root (as today); owns a pending remote termination, a fact kept in the guarded per-CPU slot (not the facade field of today), set in the prepare hold that publishes and cleared in its completion hold, on the syscall and the exception path alike; has the target's suspended claim with a Clear wait control (a prepared switch), reading the Running claim unfiltered, with the same guard on the "both terminal" branch; has a mailbox that is not Idle; or has a deferred current.
2. **Every hold that makes a CPU unstoppable checks the mailbox under T first.** `prepare_preemption` (preemption and yield) returns to its caller, which polls next. `prepare_suspend` leaves the control `Pending`, which the precommit handles, and diverts to the rendezvous reaper through a new plan variant. The idle poll returns a variant that makes its caller poll, not one that relies on the IPI's latch. The exception path's prepare hold checks on every iteration (item 4). The termination dispatch already does.
3. **Where the retry lives (decided: in the kernel).** A refusal is a short wait that ends at a hold of the target's own, which the kernel can see and userspace cannot. Recommended: every termination syscall retries in the kernel as ProcessExit does (release T, check its own mailbox, try again), so `WOULD_BLOCK` is no longer returned for a refused stop plan. The alternative keeps `WOULD_BLOCK` and makes Wyrmroot retry it, which init does not do today even for the root-switch refusal.
4. **The exception path takes a Stop wherever it finds one.** `terminate_exception_with_remote_stops` returns whether a Stop was found, at its first synchronization and in each iteration's hold before the preparation; on a Stop its callers go to the rendezvous reaper (`handoff_current_rendezvous_from_carrier`) instead of `terminate_current`, and the exception's own termination is dropped. A Retry has changed nothing by then (`prepare_remote_process_exception` returns before it reserves), so nothing is undone. Recorded consequence: a Thread stopped by a ThreadTerminate while it takes a fatal fault is ended alone, and its Process is not.
5. **The stopped side keeps its panics,** now invariants: a staged outbox (items 1 and 4), a prepared switch (item 2). The untraced case is closed on the syscall path by item 1 (a Stop published before the prepare hold is seen by its check; after it, the pending fact refuses; the completion retires the caller's Running claim in the hold that clears the fact) and on the exception path by item 4.
6. **Tests (host).** The function over each fact, the mailbox and the deferred current included. Through the fixture: a termination whose target is in each unstoppable state publishes nothing and succeeds once the state ends; a Stop published before a preemption, a suspend and an idle switch is found by that hold's check and the transition is not made. The exception path, the trampoline's order and the mailbox reclaim order have no host harness: boots only, said as such.

**As built (2026-11-15).** Deepwyrm `bea8a57` (revision 2) and `3299f77` (the review's three changes), by an Opus worker (Claude Opus 5.5) in lane `lane/m5s7-stoppable`; reviewed, checked and integrated by the coordinator. No ABI crate changed, so Wyrmroot and the SDK keep their pin.
1. *The decision* is `decide_stop_publication` (`kernel/src/syscall/stop_publication.rs`), pure over `StopTargetFacts`; `terminal_stop_plan` gathers the facts and calls it. Refusals: root-switch flight, `last_scheduled`, no or foreign active root (as before); a pending termination (`CpuSharedState.pending_remote_termination`, set in the hold that publishes and cleared in the completion hold, syscall and exception path); a deferred current; a mailbox that is not Idle (`RendezvousMailbox::stop_is_idle`); the terminal Thread's suspended claim with a Clear control (the Running claim read unfiltered; the "both terminal" branch takes the same guard).
2. *The holds.* `prepare_preemption` returns `Return` and all four callers poll next; `prepare_suspend` returns the new `NativeSuspendPlan::ServiceRendezvous` with the control still `Pending`; the idle poll returns `NativeIdleSuspendPoll::ServiceRendezvous` with the control still `Idle`; the exception loop looks at the top of every iteration. Each reads the mailbox with one atomic load (`stop_requested`), which consumes nothing.
3. *The retry.* The three terminate syscalls return `Retry` on a refused plan and the dispatch handles it as for ProcessExit. A refused plan is computed whole before anything is reserved, published or marked, so a retry starts from unchanged state; each try resolves the handle again and so returns what a first try would at that moment.
4. *The exception path* returns `ExceptionTermination::{Terminated, Stopped}`; on `Stopped` the terminal reaper calls `service_current_rendezvous` (both reapers pivot to the same per-CPU stack, as `enter_scheduled_fresh_thread` already does). `settle_dispatched_control` now completes a remote stop before it looks at `ServiceRendezvous`, so a completed termination whose return is refused and whose exception finds a Stop reaches the reaper.
5. *The stopped side's panics* are unchanged; their comments name what upholds them.

*The coordinator's review of `7bc0eea` (now `bea8a57`), three changes, built in `50523ea` (now `3299f77`):*
- *F1.* The Stop acknowledgement wait and the five retry pauses spin with IF clear and never acknowledged a TLB shootdown (§9). `await_live_remote_stop` takes a spin service and the retry pause is one function; both call `service_local_tlb_shootdown` on every iteration. No root-switch flight is open, the CR3 is the resident Process root and no lock the service takes is held at any of the six sites.
- *F2.* The holds' check called `take_notification`, which swallows a pending Wake. No lost wake was found (the IPI's latch drives the idle rescan and the poll follows in the same hold), but a check should change nothing: it is now the one load above.
- *F3, an addition to item 1 by the coordinator.* A Running target is refused while its CPU still holds any suspended claim (`StopRefusal::SwitchUnfinished`): a switch whose destination has not completed its handoff hold, where the stop's retirement of the Running claim would fail (`SwitchPending`). Before, only code order kept a Stop from being taken there (the handoff hold directly follows the synchronization at all seven call sites, checked). Every state with a Running claim beside another Thread's suspended claim is ended by a hold of that CPU's own.

*Tests (host).* The function over every fact; through the fixture, a Stop for the outgoing Thread and for the destination refused across a wait's prepared switch and a yield and published after `complete_switch_on`; the mailbox Idle only after its reclaim, and the check consuming no Wake. Each fails without its change except the positive cases. No host harness reaches the four hold checks, the exception loop and its routing, the pending fact's set and clear, the retry loop, the trampoline's order or F1: boots only, and no boot was shown to force D1, R2, R3, DD2, DD4 or F3.

*Checked (development tier), by the coordinator at `50523ea`:* kernel host tests (1,375), `xtask clippy` with the ratchet unchanged (236, 87), `kernel-check`, `fmt`. Re-signing changed the hashes and not the code (`git diff 50523ea 3299f77 -- . ':!Plans'` is empty).

*Boots, with Wyrmroot `b0d76c5`.* The worker's at `7bc0eea`: one on one CPU and ten `--smp`, all passing. At `50523ea`: one on one CPU passing; ten `--smp`, two failing with `unavailable: memory`. The host was by then at a load of 8 to 19 from unrelated jobs, so the coordinator booted `c45799e` and `50523ea` alternately, twelve `--smp` each: two baseline failures and one of the build, none with a kernel panic (§9).

*Diagnosis of the build's failure (`.tmp/dev-boot/1794748499790404399`; diagnostic lane `lane/m5s7-stop-diag2`, `46cfe39` to `95cf307` on `50523ea`, not integrated, 22 `--smp` boots).* The coordinator first read its paused state as a CPU waiting for a Stop that was not coming. That was wrong: `CR3=0x95000` is system-init's root, the two CPUs in the kernel hold consecutive tickets for T with nobody holding it, and init had answered the next request before the pause. Nothing was stuck. With every termination syscall timed, the longest in a passing boot was about 6 ms and none was refused or retried; in a failing boot (`1794753210841040967`) the terminate took about 6 ms and the missing second lay outside it. The same three failure forms occur at baseline and on kernels of 2026-11-14. The diagnostic boots also found the deadline-wake panic (§9).

*Security review of §10.16 as built.* By the coordinator (Claude Mythos 5.2), 2026-11-15, at `7bc0eeacb003d83656ba3fa4a1ddc396d05c064f` and `50523ea209ad3585f7b7476807126857385d98a7` (now `bea8a57b764a6d70dc4a25e534eac85854d6704d` and `3299f774b0ed862c8c9a0bec73f48920bfa43b2b`), the whole diff from `c45799e` read against revision 2; the author was the worker (Mike, 2026-11-15, §9). No Critical or High finding left open.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| F1 | High once a Process has Threads on two CPUs; latent today | The IF-clear spins above never acknowledged a TLB shootdown | Fixed: `3299f77` |
| F2 | Low | The hold check consumed a pending Wake | Fixed: `3299f77` |
| F3 | Medium (an invariant held by code order only) | A Stop could be published to a switch's destination before its handoff hold | Fixed: `3299f77` |
| S1 | Low | The kernel retry has no bound and runs with IF clear, as ProcessExit's did; each refused state ends at a hold of the target's own, and no state a caller can hold open was found | Accepted (Low), as in the design review |
| S2 | — | A Thread stopped by another termination while it takes a fatal fault ends alone and its Process is not ended for the fault; this equals the termination having won slightly earlier | Recorded consequence (revision 2 item 4) |
| S3 | — | `service_published_stop` halts the CPU if the Stop its hold saw is gone; only an initiator's 20,000,000-spin timeout withdraws one, and that halts too | No change |

Not read: the three test-support runtimes beyond their signature changes, and `rendezvous.rs` outside the two new readers. No new `unsafe`.

*Hash map (re-signed 2026-11-15, code unchanged):* `4ea948e` → `956c9d4`, `7bc0eea` → `bea8a57`, `50523ea` → `3299f77`.

### 10.17 Step 7: security review of §10.14 and §10.15 as built (2026-11-15)

Independent, read-only, Claude Opus 5.5, 2026-11-15, at Deepwyrm `f4a2cb28cce114d73948707cc7d3b064b274dd5f` (the diffs `b3a78bf..b9095c5` and `33cc63b..c1537d7`). **Effort:** the coordinator requested high effort in the spawn; the reviewer reported its configured effort as low all the same, so the request did not take, and §9's row on review effort stays. Findings checked against the code by the coordinator. §10.16 is not built and is not covered.

| # | Sev. | Finding | Disposition |
|---|---|---|---|
| B-1 | Medium (High if an unprivileged Process can hold a running Process's AddressRegion with map rights; not established) | A regression from §10.14: the first teardown step calls `begin_retiring` without the shootdown-initiator lock S, and `begin_retiring` refuses a root whose mutation is still `Prepared` or `Published`; the step panics on any refusal ("an owed root did not become retiring"). A Process mutating another's region publishes a shootdown and waits without T or P; if the target exits and its last resident leaves before the initiator completes, the dead root is queued with the mutation still in flight, and the next drain with a teardown allowance panics. Before §10.14 a step never touched the coherency phase, and only the retire did, under S (D1 option B4) | Fixed: Deepwyrm `ea1200d`. A step that meets a mutation in flight does nothing and stays queued, as for a resident (`begin_teardown_step`); every other refusal still panics and the retire keeps S. Two host tests, one of which fails without the decision. No boot reaches the interleaving |
| R-B1 | Low | A table step's error after earlier frees panics the caller; no job layout was found to reach one (no user large leaf is written, nothing clears an intermediate entry without reclaiming it) | Accepted (Low): a kernel inconsistency either way |
| R-B2 | Low | The retired-root proof on a retiring root with a non-zero user entry returns after its transaction began; the transaction's drop resets it | Accepted (Low): reachable only with wrong counts |
| R-A1 | Low | The reaper's later holds run `drain_cleanup_queue`, and so one `retry_deferred_interrupt`, with a root-switch flight open; the queue is empty there | Accepted (Low): older than this step |
| Q1 | — | Whether an unprivileged job can hold a running Process's AddressRegion with map rights (Wyrmroot's grants) | No, at Wyrmroot `b0d76c5`: the loader maps the image and then moves the root into the child's own init message or closes it before the first Thread starts, and a job's own root handle carries no TRANSFER right. So B-1 was Medium and latent, reachable only through a future grant |
| Q2 | — | Whether a family-G initiator's own Process can become quiescent while its shootdown is `Published` (a Stop taken inside the await), which would reach B-1 within one Process | No: the wait services only its CPU's TLB mailbox with interrupts off and takes no Stop, and the waiting CPU is resident on its own root throughout. Nothing stays `Published`: the initiator completes once every target has acknowledged, holding only S, and panics after 1,000,000 wait steps |

*B-1 as fixed, checked (development tier).* By the coordinator at `ea1200d`: kernel host tests (1,366), `xtask clippy`, `kernel-check` and `fmt`. The worker's boots with Wyrmroot `b0d76c5`: one on one CPU and six `--smp`, all passing, no panic, teardown owed 0.06 to 0.20 s (`.tmp/dev-boot/1794724292956084146` to `…4683049888324`). A retiring root refuses map, unmap and protect with `BAD_STATE` on every path, before anything changes.

No finding on its other items: residency is entered before every CR3 load and cleared only after the switch away, the stop path's guard-free window included; `begin_retiring` is one way and closes `enter`, `prepare_mutation` and `root_for_process`, through which every cross-Process session, usercopy, pin and fault passes; nothing reads a dead root's leaves after phase 1; `RoleSlot.tables`' two meanings have no reader that confuses them, and a reused slot's generation cannot match a stale parent; the table step's bounds and termination hold; the detached removal runs `unmap`'s transaction unchanged and the normal `unmap` path is unchanged; the outboxes cannot overflow the registry's capacity and are released only on their own CPU; teardown steps run only in full drains, in the places they ran before. It did not re-enumerate every acquisition of T (it relied on §10.15's audit), and it did not read `rendezvous.rs`, the precommit and commit bodies beyond the classification, or the host tests. It found nothing that changes D1, R2, R3, DD2 or DD4, and §10.16 would not close B-1.

### 10.18 M5 as built: step 7's final boots and the stage's state (2026-11-15)

**The stage.** M5's steps 1 to 7 (§10.6) are built at the development tier. Each has its own record: the kernel side and its reviews in §10.7 to §10.10, the stage's security review and its batch in §10.11, step 6 in §10.12 and its stop in §10.13, and step 7 in §10.14 (teardown by tables), §10.15 (drained holds, the Stop's handoff classified once), §10.16 (a Stop published only to a CPU that can take it) and §10.17 (the security review of §10.14 and §10.15; §10.16's is in its own section).

**The final triple.** Deepwyrm `9f27199` (code; the checkout was at `2ebde4a`, a record-only commit after it), Wyrmroot `b0d76c5`, SDK `56eb579`. Wyrmroot and the SDK keep their pin of Deepwyrm `23972de`: `abi/` and `crates/` are unchanged since it (`git diff 23972de 9f27199 -- abi crates` is empty), and the pin resolves from the remote, so a repin waits for a push, which is Mike's to authorize. `dev-boot` built the kernel from the checkout (`--deep-repository`).

**Step 7's commits** (Deepwyrm, all signed): §10.15 `b3a78bf` to `b9095c5`; §10.14 `c1537d7` (merged `fdaa5a4`); B-1 `ea1200d`; §10.16 `bea8a57`, `3299f77`; the deadline wake `df41b9a` (merged `9f27199`). Wyrmroot: the probe `b0d76c5`.

**Final boots (development tier, QEMU TCG, not hardware times; by the coordinator).** `dev-boot --check` once on one CPU and 40 times with `--smp`, one at a time, host load 3.4 to 8.1 on 16 cores (`.tmp/dev-boot/1794754620005879165` to `…7296624690053`).

| | Step 6 (§10.12, §10.13) | After §10.14 | Final, 40 `--smp` |
|---|---|---|---|
| Boots passing | see §10.13 | see §10.14 (one panicked) | 40 of 40, and the one-CPU boot |
| Kernel panics | the shutdown panic once in about 30 | the prepared-switch panic once in 21 | none |
| Teardown owed, longest stretch | 3 to 6 s in 3 boots | 0.06 to 0.22 s | 0.06 to 0.29 s |
| Finalization owed, longest stretch | 0.90 s (one boot) | not recorded | 0.14 to 0.97 s in 39; 2.9 s in one (§9) |
| Longest step | 38.9 ms (teardown) | not recorded | 5 to 14 ms |

None of the 41 boots showed the stop panics, the deadline-wake panic, `foreign`, `unavailable:` or a timeout. No boot was shown to force the states §10.16 refuses (§9's rows say which rest on host tests and the review alone).

**Lanes.** None remain (`worktree-lanes.py audit --strict --expect-none deepwyrm wyrmroot wyrmroot-sdk` passes). The diagnostic lane `lane/m5s7-stop-diag2` (`46cfe39`, `9488ed0`, `d269b02`, `95cf307`) was retired and its branch deleted on Mike's word, 2026-11-15; its commits were never integrated, and the boots it produced stay under `.tmp/dev-boot/`.

**What M5's close waits for (Mike).** *Mike, 2026-11-15: bound finalization first; that is step 8 (§10.19), built the same day at Deepwyrm `9032966`. The probe that halts the BSP while work is queued was built on his word the same day (Wyrmroot `1dc2efe`, §10.19). Left to him: the deadline row, and the row on the steps a BSP syscall takes while finalization is owed (§9). The triple is now Deepwyrm `9032966` (code), Wyrmroot `1dc2efe`, SDK `56eb579`.* Two rows of §9: the check's one-second deadline on a busy host, and the one boot whose finalization stayed owed for 2.9 s. Carried past M5 by §9 with their stages: the two-thread probes (D1, F1, review D-1) with root [`TOOLCHAIN_PLAN.md`](../../plans/toolchain/TOOLCHAIN_PLAN.md) step 3, and global frame exhaustion with M9. Nothing of step 7 is pushed.

**M5 closed (Mike, 2026-11-15: "Yes, close M5").** He leaves the check's one-second deadline as it is and accepts the steps a BSP syscall takes while finalization is owed (§9). The stage's final state: Deepwyrm `9032966` (code; the records after it are plan-only), Wyrmroot `1dc2efe`, SDK `56eb579`, at the development tier, all signed and none pushed; Wyrmroot and the SDK keep their pin of Deepwyrm `23972de` until a push lets them repin, and `abi/` and `crates/` are unchanged since it. No lane is left. M5 added nothing that closes with it: its probes are part of `dev-boot --check`, which stays. Carried past M5, each with its stage in §9: the two-thread probes (D1, F1, review D-1) and the SDK arena's lock with root [`TOOLCHAIN_PLAN.md`](../../plans/toolchain/TOOLCHAIN_PLAN.md) step 3; global frame exhaustion with M9; the one 2.9 s boot, not reproduced, with M8.

**Pushed (Mike, 2026-11-15: "make sure commits are signed, then push").** Every unpushed commit was checked first: 80 in Deepwyrm, 18 in Wyrmroot and 8 in the SDK, all good signatures by Mike's configured key, each remote an ancestor of the local `main`. Pushed over HTTPS, Deepwyrm first: Deepwyrm `main` at `8d04ed8`, Wyrmroot at `1dc2efe`, the SDK at `56eb579`. No repin was made, and none is needed, which corrects the lines above that say one waits for a push: Wyrmroot pairs with a kernel by its ABI fingerprint (`toolchain/versions.toml`), and `abi/` and `crates/` are unchanged from the pinned `23972de` to `8d04ed8`, so the pin still names the same ABI. Before Wyrmroot and the SDK went out, the exact triple passed `dev-boot --check --smp --sdk` with the built SDK (`.tmp/dev-boot/1794774165888320268`: no panic, 55 owed-work wakes, none unsent, longest finalize gap 3.4 ms).

### 10.19 Step 8: a floor under the rate of owed finalization: design (2026-11-15)

From the coordinator, on Mike's decision (§10.18). Not built.

**What was measured.** In `.tmp/dev-boot/1794755755750099404` finalization stayed owed for 2.9 s. The boot's finalize work was ordinary (1,660 steps, 0.54 s in all, longest step 0.7 ms; a boot with 0.16 s owed took 1,562 steps and 0.49 s). So the steps were not slow: they were far apart. A step is taken once per drain (§10.12 item 5), and drains come from syscall returns and refused faults on any CPU, from the idle BSP, and from the BSP's timer gate. With the BSP in user code that makes no syscalls (the check's CPU hogs) and nothing else entering the kernel, the only drain is the BSP's timer gate, once per interrupt: the default quantum is 5 ms, so about 200 steps a second, and one fully committed 256 MiB object is about 130 steps. An AP's timer gate grants nothing (`allow_teardown_step_here`), and an idle AP takes no step (`idle_work_remains` is BSP-only). This is step-5 review R5; that this boot is that case fits the figures and is not shown directly.

**Design.**
1. **More than one step at the BSP's timer gate.** When the BSP's timer gate drains and finalization is still owed after that drain's own step, it takes further finalize steps, up to `FINALIZE_TICK_STEPS` (4) in all for that gate. Every other drain keeps its one step.
2. **A hold stays one step long.** Each further step runs in its own hold of T and P, released between steps, so the longest hold is still one step (§10.12's K R-1: no finalize step exceeded 0.9 ms) and waiters on the ticket lock get their turn in between. Each further hold looks for a Stop first and stops stepping if one is requested (§10.16 item 2's read), and ends drained under §10.15's rule.
3. **The floor.** While finalization is owed, the BSP is in user code and it takes a timer interrupt at least once per quantum, at least 4 steps (2,048 entries, about 8 MiB of committed pages) are taken per 5 ms: a job's largest budget, 512 MiB (131,072 pages, about 257 steps), is finalized within 65 quanta, 0.33 s, plus its wait behind objects queued before it (the queue is FIFO and the jobs' limit bounds the total). The cost is taken from whatever runs on the BSP: at the measured 0.32 ms average step, about 1.3 ms in each 5 ms while finalization is owed, and at the worst measured step (0.9 ms) 3.6 ms, with interrupts off across the gate as today.
4. **Not changed.** Teardown's allowance and its one step per BSP tick (§10.10, §10.14); the AP gates; the idle loops; the step's budget (`FINALIZE_STEP_ENTRIES`); what a syscall or fault refuses while finalization is owed.
5. **Report.** `[steps]` already reports `call-steps finalize` and `owed-longest-us finalize`; nothing is added unless the worker finds the gate's steps cannot otherwise be told apart from the others in a boot.
6. **Tests (host).** The count of steps a drain takes, as a pure function of the drain's kind and of whether finalization is still owed, over every case; through the memory authority, four steps free four budgets and leave the indexes whole, and a queue that empties early stops the loop. The gate's loop itself is target-only: boots, said as such.

**To be established by the worker before it builds (stop if one fails).** Which function is the BSP timer gate's drain, and that an AP's gate never reaches it. That a timer interrupt reaches the BSP at least once per quantum while it is in user code and finalization is owed, including when its Thread is the only runnable one; if none is guaranteed, say what arms one, and stop: the floor then needs a deadline of its own, which is a design change. That releasing T between steps inside the gate is sound there (what the gate holds, what a Stop or a reschedule published between two steps meets). That four steps do not overrun what the gate's stack and the step report's nesting assume (§10.12 review D4).

**Expected, to be measured, not promised:** with the hogs on the BSP the longest owed stretch falls by about four; §10.18's 39 ordinary boots (0.14 to 0.97 s) should stay under 1 s and the 2.9 s case should not recur in 40 `--smp` boots.

**Check of the design against the code (2026-11-15): the premise is false; the design above is withdrawn.** By the worker (Claude Opus 5.5) at `a78c5bf`, before building; nothing was built. One pass of the BSP's user-mode timer gate (`native_runtime_timer_pre_iret`) already runs `drain_finalizers` up to four times in three holds of T: through the q35 retirement safe point inside `with_synchronized_runtime_at_safe_point` (reached from `authorize_timer_return`, `has_reschedule_request` and `prepare_quantum`) and through `service_pending_timer_expiries_on_bootstrap`. Each drain ends with a finalize step. So the BSP with a hog on it already takes about four steps per quantum, the floor item 1 asked for, and "one step per tick" (the coordinator's reading above, and review R5's wording) is not what kept finalization owed for 2.9 s. Also established: a quantum is armed on every return to user mode whether or not another Thread is runnable, so the BSP's gate does run once per 5 ms; an AP's gate drains nothing; a kernel-origin timer interrupt does not reach the gate. And two limits of the figures: `owed-longest-us` is the longest time the queue stayed non-empty, not one object's wait, so jobs ended back to back can hold it up while every object finishes quickly; and a finalize step taken while another step is being timed on its CPU is not counted (`timed_nested`), so `call-steps finalize` is a lower bound.

**Revision 2: measure what a bound would bound, then decide (2026-11-15).** The cause of the 2.9 s is not known, so no bound is designed yet. First the `[steps]` report gains what tells the cases apart, as lasting report lines, not a diagnostic lane:
1. *One object's wait:* the longest time from an on-demand object's finalization being queued to its completion (`finalize-wait-longest-us`), with the pages it freed.
2. *Starvation:* the longest time between two finalize steps while the queue was non-empty, and from an object being queued to the first step after it (`finalize-gap-longest-us`).
3. *Where steps come from:* finalize steps counted whether or not another step is being timed, split by what drained: the BSP's timer gate, a syscall return, a fault, an idle loop.
4. No change to when or how many steps are taken, to the kernel's locking, or to the ABI. Host tests for the report's arithmetic where it is portable.
Then one boot on one CPU and twenty `--smp`, each reporting the new lines beside `owed-longest-us`. If the longest wait of one object and the longest gap are both short (the 2.9 s being the queue refilled by back-to-back jobs), the finding is the metric and nothing needs a bound; if a gap is long, the report says which drain was missing, and the bound is designed for that and brought to Mike before it is built.

**Revision 2 as built and measured (2026-11-15).** Deepwyrm `3d59c89` and `0ade84d` (merged `03e3a9d`), by the worker (Claude Opus 5.5) in lane `lane/m5s8-finalize-floor`; reviewed and checked by the coordinator at `0ade84d`: kernel host tests (1,388), `xtask clippy` (ratchet 236, 87), `kernel-check`, `fmt`. Report bookkeeping only: nothing about when or how many steps are taken, the locking or the ABI changed.
- *New `[steps]` lines.* `finalize-wait-longest-us=… pages=…` (one object, queueing to completion); `finalize-gap-longest-us` (the longest time with finalization owed and no step running, an open gap at the report included); `finalize-steps gate=… syscall=… fault=… idle=… other=…` (every step, by a per-CPU tag set at each kernel entry and resume point; `syscall` includes the BSP's drains at syscall safe points); `finalize-step-longest-us` (over every step, from before P is taken). The clock is the report's own (`monotonic_now`); the state is relaxed atomics written under T and a per-CPU tag. Wyrmroot's `dev-boot` forwards the lines unchanged.
- *The open slot.* All five stepped loops (region steps, the fill-in's two loops, commit, create's zeroing) left `started[cpu]` open at their normal exit; `step_report::call_ended` now runs at every exit. Each call's last step is now counted, so `call-steps` and `call-longest-us` for map, unmap, protect, fill, commit and create are not comparable with earlier records (one CPU: map 347 to 658 steps). `stops-between-steps`, `parked-ended` and the owed figures do not use the slot.
- *Tests (host).* The wait, gap and step bookkeeping over scripted sequences; the slot closed at a call's end, a last step counted, a parked call resumed on another CPU counted once (four fail without the change); a step through the real authority reporting each object's slot, frames and completion. The tags and the call sites have no host harness.

*Measured (development tier, QEMU TCG, Wyrmroot `b0d76c5`, host load 2.8 to 7.0; 32 boots, all passing, no panic).* At `3d59c89`: one on one CPU and twenty `--smp` (`.tmp/dev-boot/1794759152272144222` to `…0730427181054`). At `0ade84d`: one and ten (`…1296109550934` to `…2011322837063`).

| | One CPU | `--smp` |
|---|---|---|
| One object's longest wait (always a whole 512 MiB budget) | 0.17 s | 0.20 to 0.39 s |
| Longest gap between finalize steps while owed | 5.3 ms | 2.2 to 7.5 ms |
| `owed-longest-us finalize` | 0.18 s | 0.20 to 0.89 s |
| Finalize steps in a boot | 1,589 to 1,644 | 3,571 to 6,246 |
| Longest finalize step, over all steps (`0ade84d`) | 0.79 ms | 1.06 to 2.52 ms |
| Longest step of any call (`0ade84d`) | 5.1 ms (map) | 8.9 to 12.5 ms (map; unmap once) |

- *No starvation, and one object is quick.* A whole budget finalizes in 0.4 s at most, about one step a millisecond, most from syscall returns and the BSP's gate next.
- *The long owed stretches are overlap.* In the three boots over 0.4 s (0.89, 0.57, 0.45 s) the longest single wait was 0.37, 0.24 and 0.38 s: each object finished in ordinary time and the queue did not empty between them. `owed-longest-us` is therefore not a latency; `finalize-wait-longest-us` is.
- *The 2.9 s boot is not explained.* It did not recur in 30 `--smp` boots. Overlap fits it (about eight budgets back to back) and so would the case below; neither is shown.

**What a bound would bound (read-only check by the worker, `0ade84d`; §9).** Nothing wakes the BSP when an owed finalization or teardown is queued: `defer_finalization`, `drain_cleanup_queue` and `queue_owed_teardown` publish no wake, and `publish_bsp_service_wake` is called only for the q35 checks and when an AP changes a deadline. A BSP halted idle is then woken only by chance (a runnable-work wake that picks it) or by its hardware arm: the earliest wait or Timer deadline, else the clock's maintenance arm. Meanwhile only syscall returns and refused faults on other CPUs step; an AP's gate and an idle AP do not. Once awake the BSP steps without halting until the queue is empty, in both idle loops. Nothing was found against an idle AP taking finalize steps (`idle_finalize_step` assumes nothing of the BSP); not tested.

**Revision 3. Approved by Mike, 2026-11-15 ("build the wake"); built the same day with a narrower rule than item 1 (as built, below).**
1. *The wake.* A hold on a CPU other than the BSP that queues an owed finalization or an owed teardown publishes the BSP's wake, once for the hold however many it queued. A BSP halted idle then wakes, finds `idle_work_remains` true and steps without halting until the queues are empty, as it does today once awake. On a BSP that is not idle the wake changes nothing: its gate, its syscall returns and its idle loops drain already. The BSP's own queueing needs none.
2. *The bound.* After a queueing the next step is taken within the wake's delivery plus the BSP's way to its next drain: at once when it is idle, within a quantum when it is in user code, at its return when it is in the kernel (the longest step of any call measured is 12.5 ms). So the gap is bounded by about a quantum plus one step in every state, and `finalize-gap-longest-us` shows it.
3. *Report.* `[steps]` counts the wakes published for owed work, so a boot shows the path ran. The teardown step's timing no longer overwrites an open slot of another call (§9): both steps are recorded.
4. *Not changed.* How many steps a drain takes, the AP gates, whether an idle AP steps (it still does not), the allowance, the ABI.
5. *Tests (host).* Whether a hold publishes the wake, as a pure function of the CPU and of what the hold queued; the teardown step's timing inside another call's step. The wake's delivery and the idle loops' reaction are target-only: boots, where the wake count and the gap line are the evidence. No boot forces a halted BSP at the moment of queueing; said as such.

*To be established by the worker before it builds (stop if one fails):* which primitive wakes a halted BSP without asking it for timer service, and that it may be published from the queueing holds (what they hold, and the lock order against what the primitive takes); that both idle loops, once woken by it, reach `idle_work_remains` and step rather than halt again; that a wake arriving just before the BSP halts is not lost (the idle commit's rescan); and what the wake costs a BSP that is busy.

**Revision 3 as built (2026-11-15).** Deepwyrm `b72eb02`, `fec1c26` and `9032966`, all signed, the first two by one Opus worker and the third by another; each reviewed by the coordinator, who re-ran the checks. Main was fast-forwarded to `9032966` and the lane retired. Wyrmroot `b0d76c5` and the SDK `56eb579` are unchanged; `abi/` and `crates/` are untouched, so their pin stays (§10.18).

- *The rule is narrower than item 1.* `b72eb02` woke the BSP for every hold off it that queued owed work. The coordinator's review found that this lets a job on another CPU interrupt the BSP at the rate of its own syscalls. As built (`fec1c26`), a hold off the BSP wakes it once, at its end, in two cases only: it queued into a queue of owed finalization or owed teardown that was empty, and that queue is still non-empty when the hold ends; or it retired the bootstrap's root and teardown is owed when the hold ends.
- *Why that is enough.* The BSP halts only when it has nothing it can step. Both idle loops go round without halting while finalization is owed. The suspend-idle loop also goes round while teardown is owed. The main idle loop halts with teardown owed only while the bootstrap's root is not yet retired, because its visit refuses until then (§10.10 item 5); the second case covers the moment that changes. So a queue that was already non-empty is either keeping the BSP awake or cannot be stepped by it, and needs no wake. The BSP's own holds need none: any interrupt ends its halt and both loops go back to their check.
- *What it costs a job to cause a wake.* A drain takes its finalize step in the hold that queued (`drain_finalizers`), so an object of at most one step (512 entries) is finished within the hold and sends nothing. Each wake therefore needs an object of more than one step, or a process exit.
- *Mechanism.* One byte per CPU, `OwedHoldState` (`kernel/src/syscall/hold_end.rs`), with the pure decision `owed_work_wake`. A hold marks events in it: `note_owed_finalizations` when the queue held nothing, `queue_owed_teardown` when the queue was empty, `finish_quiesced_process_root_retirement` for the primordial Process. `check_hold_end` settles them under T against what is owed then. `HoldEndCheck::after_release`, a new hook the guard calls after it releases T, delivers the wake: a Wake in the BSP's mailbox and the rendezvous IPI. The mailbox publication is an unconditional store, so it cannot be refused by a busy mailbox, and the IPI is always sent.
- *A wake that could not be sent stays pending* (`9032966`; coordinator's review of `fec1c26`). Under the from-empty rule nothing else would retry it: the queue stays non-empty, so no later hold marks it. The sending CPU's next hold end tries again. Each failed attempt is counted once as unsent.
- *A wake just before the halt is not lost.* An IPI taken before the idle commit leaves the latch that makes `commit_current_idle` return `RescanRequired`, and both loops then go round; one still pending at `sti; hlt` ends the halt. A BSP that is not idle only latches it.
- *Nothing else off the BSP turns its idle checks true* (worker's reading, checked in review). The checks read the two queues and the bootstrap's root region. The queues are pushed only by `defer_finalization` (seen through `note_owed_finalizations`), by `queue_owed_teardown`, and by the teardown step's requeue, which puts back an entry the step took in the same hold and marks nothing: the queue was already non-empty when that hold began. The root region is cleared by `finish_quiesced_process_root_retirement` (marked), by `retire_owed_root` (never the primordial), and by `finish_terminal_teardown`, which is the end of the system and completes every owed finalization itself.
- *Cost.* Every hold end now looks up the current CPU twice, once under T and once after the release (a read of `IA32_GS_BASE` each), and loads the byte. Not measured on its own; the step lines of the boots below are within the earlier spread.
- *Report.* `[steps]` has `owed-wakes=N unsent=M queue=Q retirement=R`. A teardown step taken inside another call's timed step keeps that call's start, and both are recorded (§9).
- *Tests (host).* The decision as a 13-row table, which fails against `b72eb02`'s rule. Six tests that take `OwedHoldState` through whole holds (mark, settle, take, put back); they fail with the put-back made a no-op and with the retirement cause dropped. The report's counts. The nested teardown timing. No host harness reaches the per-CPU statics, the hold-end call or the send.
- *Checks (coordinator, at `9032966`).* `host test -p deepwyrm-kernel --no-fail-fast` exit 0 with 1,397 passed; `xtask clippy` exit 0 with the ratchet unchanged (236 and 87); `xtask kernel-check` passed; `fmt --check` clean.
- *Boots (development tier, QEMU TCG, not hardware times).* At `fec1c26`, by the worker: one on one CPU and ten with `--smp` (`.tmp/dev-boot/1794764868869923523` to `…5578827511364`), host load 1.3 to 14.6. All passed with no panic. The `--smp` boots sent 20 to 49 wakes each (21 to 63 under `b72eb02`'s rule), the one-CPU boot none; the longest gap between finalize steps was 6.0 ms, and the longest wait of one object 0.38 s. At `9032966`: the worker's one-CPU and `--smp` boots (`…8034851354736`, `…8110655095909`) and the coordinator's `--smp` boot of the merged kernel (`…8326605431790`, host load 13: 39 wakes, gap 5.2 ms) passed with no panic. Every boot had `unsent=0` and `retirement=0`.
- *Not shown.* No boot has the BSP halted at the moment work is queued, so no boot shows the wake shortening a gap: the bound of item 2 rests on the reading above and on the host tests. The retirement wake and the retry of an unsent wake ran in no boot. No probe drops small on-demand objects off the BSP, so the rate rule's effect is not measured. The 2.9 s boot (§10.18) is still unexplained; the case this closes would fit it and is not shown to be it. Whether a probe is built for the first of these is Mike's decision at M5's close (§9). *The first of these was measured the same day: the probe, below.*

**The probe (Mike, 2026-11-15: "Build the probe").** Wyrmroot `243c074`, `b84044e` and `1dc2efe`, signed, by an Opus worker; reviewed by the coordinator, who re-ran the checks (`xtask test fmt`, `clippy`, `unit`: exit 0, 1,233 unit tests) and one `--smp` boot. Main was fast-forwarded to `1dc2efe` and the lane retired. The triple is Deepwyrm `9032966` (code), Wyrmroot `1dc2efe`, SDK `56eb579`.

- *What it does.* `hello close-spin` commits a 512 MiB on-demand object (the commit stops at the job's quota, 131,071 pages), calibrates a user-mode loop against the clock, closes the object, and spins half a second with no syscall and no fault; then it prints the time it spun and the APIC ID before and after. `dev-boot --check` runs it three times before the CPU hogs start, with usage settled before each run, so each close finds the queue empty and the BSP is idle unless the job is on it.
- *What the check requires.* The kernel's report must have the `owed-wakes` line, with `unsent=0` and at least one wake for each run that stayed on one AP. The longest gap is printed, not bounded: a bound of half the spin was built first and could not fail for a missing wake (below), and a threshold near 10 ms would be thin on a loaded host.
- *Measured (development tier, QEMU TCG, host load 3 to 8).* Longest gap between finalize steps over the boot:

| Kernel | `--smp` boots | Longest gap | One CPU |
|---|---|---|---|
| With the wake, `9032966` | 6 with a 1 s spin (`.tmp/dev-boot/1794771149307209265` to `…1587824420995`), 3 with 0.5 s (`…3338863854730`, `…3422184282605`, and the coordinator's `…3695962571625`) | 4.4 to 6.8 ms | 5.2 and 5.3 ms |
| Without, `fac8f86` | 6 with a 1 s spin (`…1757374557977` to `…2197297387005`) | 14.5 to 22.2 ms | 5.5 ms |

  Every one of these boots passed with no panic. In a boot of the three runs alone, with the wake, the gap was 1.5 ms (`…3099453926276`).
- *Why the gap without the wake is 25 ms at most, not a second* (the worker's diagnostic commits on `fac8f86`, a ring of who took each step; runs `…2858608755900`, `…2960902012873`; the coordinator read the second run's raw lines). The first step after the close is the close's own return, on the job's AP. Nothing is sent to the BSP and no other AP steps while the job spins. The BSP stays halted until its own timer interrupt, 4 to 24 ms later. From then on the queue is stepped until it is empty, in about 90 ms: by the BSP's idle loop, or inside the syscalls and timer gates of system-init when it runs on the BSP. The deadline is inferred to be init's: its resident loop waits with a deadline of `RESIDENT_TICK_NS`, 25 ms, on every pass (Wyrmroot `userspace/system-init/src/resident_loop.rs`), every wait deadline sits on the BSP's timer, init was the only Process that ran next, and the gaps fit a 25 ms tick in random phase. Which deadline fired was not recorded.
- *So.* Revision 3's premise holds: nothing wakes the BSP for queued work and nobody else steps. Its size was overstated: in today's product the BSP's next deadline is never more than 25 ms away, so the missing wake cost at most about 25 ms per queueing. The wake brings that to about a quantum and no longer depends on init's tick.
- *The check catches a kernel without the wake.* One `--smp` boot on the diagnostic branch (`fe2b9c9`: `fac8f86` plus the diagnostic commits) failed with "the kernel reports no owed-work wakes" (`…3565921421391`).
- *Seen in passing.* While finalization is owed, one syscall of a thread on the BSP passes several BSP safe points and each takes a finalize step: about seven steps a syscall, 2.3 ms here, and up to four at each timer gate. That is how the queue empties in 90 ms, and it is paid by whichever thread runs on the BSP. Each step is still one bounded hold (§10.12).
- *Not shown.* That each counted wake belongs to a probe run: the count is for the whole boot (28 to 48), so a kernel that skipped the wake for one run would pass. That nothing else holds a periodic BSP deadline shorter than 25 ms. The retirement wake and the retry of an unsent wake still rest on host tests only. The 2.9 s boot is unexplained, and this case, bounded at 25 ms while init ticks, does not explain it.
- *Left over.* The diagnostic lane `lane/m5s8-no-wake-baseline` (`fe2b9c9`) and the branch `diag/m5s8-with-wake` (`44323c2`) held unmerged diagnostic commits that were never to be integrated. *Mike, 2026-11-15: delete them. Both branches are deleted and the lane retired; the audit shows no lane. The diagnostic boots' logs stay under `.tmp/dev-boot/`.*

## 11. M9 direction (Mike, 2026-11-13)

Mike: overcommit is handled the way Linux handles it, tailored to this architecture, OOM killer included. The design comes after M5, M7 and M8; this records the mapping it starts from.

| Linux | Deepwyrm and Wyrmroot |
|---|---|
| Overcommit modes (`vm.overcommit_memory`): heuristic (refuse one allocation larger than RAM plus swap), always, or strict commit accounting | Eager objects are already strictly committed (frames taken at create, `NO_MEMORY` when none). On-demand objects are the overcommitted reservations; the heuristic mode refuses one larger than total RAM. A strict mode, if wanted, charges an on-demand object's full size at create. The mode is a platform setting, heuristic by default |
| `oom_badness`: a task's resident pages plus swap and page tables, adjusted by `oom_score_adj` | A job's charged pages (its TaskGroup's usage, §8.4, which already counts touched pages, index nodes and page tables), adjusted by a per-job score Wyrmroot sets at launch; resident services are protected the way `-1000` protects a task |
| The kernel picks and kills inside the allocation path, and the OOM reaper frees the victim's memory early | Policy stays in Wyrmroot (root `CLAUDE.md` §6; §6.7): when an allocation finds no frames, the kernel parks the allocating thread instead of ending it and signals a low-memory event; Wyrmroot's OOM service, holding the jobs' TaskGroup handles, picks the worst job and terminates it, and the parked thread retries once frames are free. If the service cannot act in bounded time (it may itself need memory), the kernel falls back to ending the allocating Process, as it does today |
| PSI and userspace killers (`systemd-oomd`, Android's `lmkd`) act before exhaustion | A watermark signal before frames run out, so the service can act early |

Questions for M9's design, not decided here: what the kernel reserves so the OOM service can always run; whether a parked fault counts against the stop and preemption rules of §8.5; how the per-job score is carried; and whether kernel-internal allocations (page tables, index nodes) wait or fail.

## 12. M7: fragmentation that stays fast (started 2026-11-15)

Mike, 2026-11-15: start M7 with the buddy allocator's design; the coordinator reads and designs, and an Opus worker gets a plan to implement, not design work. §6.8 is the direction this follows.

### 12.1 Steps

Each step is designed here by the coordinator before it is built, approved by Mike, built by an Opus worker, then reviewed by the coordinator (the security review included, since the allocator and the boot path change) and booted with `dev-boot --check --smp --sdk`.

1. **The buddy allocator** (§12.2). **Built 2026-11-15**, Deepwyrm `1aeb551`. Closes §9's R4 (allocation costs runs × free ranges) and §5.3a's R5 (the start index's position lookup scans the initial ranges).
2. **The role table** (§6.8 item 4, §9's R1), in two parts built one after the other: 2a, a smaller slot (§12.3); 2b, storage in pieces (§12.4). Designed 2026-11-15 and approved by Mike the same day ("Approve, build 2a"; 2b follows 2a). **2a built 2026-11-16**, Deepwyrm `c19513d` (§12.6, as built). The fix for the BSP's timer re-arm, a fault found by the four-CPU icount boot, was built before 2b (§12.7, Deepwyrm `18fed40`). 2b was then built as §12.4 has it and **not merged**: it fails the stop rule (§12.9, which holds the counts and the revised design). Mike approved the revision ("Approve 12.9") and it was **built 2026-11-16**, Deepwyrm `9d62d5c` (§12.9, as built). Step 2 is done.
3. **The object index for fragmented eager backings** (§6.8 item 1, §9's R2). Designed 2026-11-16 in §12.10, in two parts: a fragmented guest to measure with, then the index. Mike approved it the same day ("Approve and build part 1"). **Part 1 built and measured 2026-11-16** (§12.10, part 1 as built). **Part 2 built 2026-11-16**, Deepwyrm `9114920` (§12.10, part 2 as built). Step 3b, allocating a fragmented backing in steps, is named there; it is designed in §12.11 (2026-11-16), in two parts like step 3 (measure the hold, then build), and approved by Mike the same day; it carries the items §9 gives it. **Step 3b part 1 built 2026-11-16** (Deepwyrm `1f01518`) and **part 2, items 1 to 10, built 2026-11-16** (Deepwyrm `42159ae`; §12.11, part 2 as built). **Item 11 and the check's two rules built 2026-11-16** (Deepwyrm `2ebf6ba`, Wyrmroot `b53b404`; §12.11, item 11 as built). Step 3b is complete.
4. **Compaction** (§6.8 item 3). **Designed 2026-11-16 in §12.12**, in three parts: a count, the cheaper paths the count selects, and a decision on whether to build page migration at all. Mike approved it the same day ("Approve all four"): page migration is not built. What this item said before the design: its design also looks for a cheaper free (§9: a finalize step costs 12% more instructions than before M7, cause not measured; Mike, 2026-11-16). Mike the same day, on how low-level code here may be written: "don't be afraid to use C++ or even C for this as I know rust tends to get kinda bloated the lower you want to go at hardware". The same day, when the coordinator said a C free would cost the same because it merges blocks too: "Odd thing to claim for sure without profiling it." So the design does not argue which language is cheaper: it builds the free path in Rust and in C or C++, boots both under `--icount` on the same workload, and chooses from the counts. A build that gains a C or C++ compiler gets it through the pinned toolchain, which the design must cover. **Built 2026-11-16 and 2026-11-17** (§12.12, the "as built" records; Deepwyrm `65d03fe`, `5eebd74`, `2fd831d`, `702f176`): node access, the free bitmap, the allocator's paths without bounds checks in Rust (it beat C in every timed region), and one walk for a leaf in lookups, release steps and decommits. Step 4 is done, and M7 with it (§12.13).

### 12.2 Step 1: the buddy allocator: design (2026-11-15; approved by Mike the same day and built: see "As built" at the end)

Read for this design, at Deepwyrm `eb5f17e`: `kernel/src/memory/physical.rs` (all), `memory/growable.rs`, `memory/frame_roles.rs` (the slot, record and manager types), `memory/frame_roles/manager.rs` (construction, `allocate`, `allocate_below`, `grown_layout`, `adopt_storage`, `check_invariants`, `cancel`, the start index), `memory/frame_roles/chain.rs` (`take_run`, `free_chain`), `memory/frame_roles/index.rs` (the frame takes and frees), the test helpers in `frame_roles/test_support.rs`, `chain_tests.rs`, `index_tests.rs` and `tests.rs` (growth), `arch/x86_64/mm/activation.rs` (`grow_frame_roles`, `allocate_zeroed_architecture_frame`), `activation/build.rs` (the ceilings), `arch/x86_64/vtd.rs` (its ceiling), and `lib.rs` (the boot order). Not read: the rest of `manager.rs`, the publisher, and the boot map's sanitizer; nothing below depends on them.

**What the code does today.**
- `PhysicalFrameAllocator` keeps the ranges it may ever hand out (`initial`) and a free list sorted by address. `allocate_run` takes the lowest range that fits (first fit); `free_run` inserts and merges. Allocation, the free's overlap check, `largest_free_pages` and `available_frames` are all linear in the free ranges. `available_frames` is on a syscall path (the TaskGroup memory query).
- The free list starts inline (4,503 entries) and, at `grow_frame_roles` right after activation, moves into the grown role table's run, sized by `free_range_bound` at one `PageRange` (16 bytes) per allocator page.
- Who allocates what, by grep over the production tree: single pages (`allocate(1)`: tables, roots, index nodes and on-demand pages through `take_run(1)`); single pages below a ceiling (`allocate_below(1, …)`: the AP trampoline below 1 MiB and the boot root below 4 GiB, both while the root is built, before activation; VT-d's table pool below the units' address width, after growth, at boot only); the grown table's own run (`allocate(layout.page_count())`, before the table is adopted); and scattered backings (`take_run(wanted.min(largest))`, any length). So after growth nothing asks for a contiguous run of a given length except `take_run`, which accepts whatever the largest free piece is.

**Decisions.**

1. *Two phases.* The range list stays as the boot allocator, unchanged, until the role table grows; the buddy allocator takes over at that moment and serves for the rest of the kernel's life. Reason: buddy metadata is per page and has to live in RAM reached through the direct map, which does not exist before activation. The boot phase makes a bounded number of allocations (the inline list already bounds it at 4,096 live runs). A side effect that matters for testing: every existing host test that does not grow the table sees the same allocator as before.
2. *Metadata outside the frames.* Free-list links live in a per-page array in the grown table's run, not inside the free frames. A kernel bug that left a mapping to a freed frame then cannot corrupt the allocator, and nothing reads a freed frame's contents. Cost: 9 bytes per allocator page (a 1-byte tag and two 4-byte links), against the 16 bytes per page of the range list it replaces. The grown table goes from 104 to 97 bytes per page.
3. *Runs keep their exact length.* A request for `n` pages takes the smallest free block that holds it, keeps the first `n` pages as the run and returns the rest to the free lists at once. A run is therefore still an arbitrary range freed whole (M1's rule at the role level is untouched), and a backing gets as few runs as the free blocks allow. Freeing a run splits it into aligned blocks, which merge with their neighbours.
4. *Blocks are aligned by absolute page number*, and a block lies inside one initial range. Two buddies merge only when the merged block still lies inside that range. Orders run from 0 to 40 (a block of 2^40 pages is the 52-bit physical limit), so the per-order state is 41 list heads and one 64-bit mask.

**Data** (in `physical.rs`).

```rust
/// Links of a free block's first page; positions are stored plus one, 0 = none.
#[derive(Clone, Copy)] #[repr(C)]
pub(super) struct FreeLink { next: u32, prev: u32 }

const BUDDY_ORDERS: usize = 41;

struct Buddy {
    /// Per allocator page (by page position): 0, or 1 + the order of the
    /// free block that starts at this page.
    tags: &'static mut [u8],
    /// Per allocator page; meaningful only where `tags` is non-zero.
    links: &'static mut [FreeLink],
    /// Per initial range: the allocator pages before it.
    bases: &'static mut [u64],
    /// Per order: position + 1 of the first free block, 0 = empty.
    heads: [u32; BUDDY_ORDERS],
    /// Bit k is set iff `heads[k] != 0`.
    nonempty: u64,
    free_pages: u64,
}
```

`PhysicalFrameAllocator` gains `buddy: Option<Buddy>`; its `free` becomes a plain inline array (it is never adopted any more), so `adopt_free_list`, `free_list_capacity_for` and the allocator's use of `GrowableStore` go. A *page position* is a page's index in the concatenation of the initial ranges, as the start index already defines it. New `page_position(physical_start) -> Option<usize>`: a linear scan before adoption (today's `start_position`), a binary search over the initial ranges plus `bases` after it. The manager's `start_position` calls it and loses its own scan.

**Invariants** (checked by a new `check_buddy`, called from `check_invariants`).
- I1. A non-zero tag `k + 1` sits only on a page whose page number is a multiple of 2^k, and the block of 2^k pages starting there lies inside one initial range.
- I2. Free blocks are pairwise disjoint, and no page inside a free block other than its first has a non-zero tag.
- I3. Every free block is on the list of its order exactly once; each list is a consistent doubly linked list; `nonempty` matches the heads.
- I4. No two free blocks are buddies of the same order whose union lies inside one initial range.
- I5. `free_pages` is the sum of the free blocks' pages.

**Operations after adoption.** `pfn` is a physical address divided by the page size. All arithmetic is checked and every refusal is decided before anything is changed, as today.

- `insert_range(start, pages)` (private; used by seeding, by the tail return and by `free_run`): find the initial range `r` holding `start` once. While pages remain: `k = min(trailing_zeros(pfn), ilog2(remaining))`; insert the block `(pfn, k)`; advance by 2^k. To insert a block: while `k < 40`, let `b = pfn ^ (1 << k)` and `m = min(pfn, b)`; stop unless the block `(m, k + 1)` lies inside `r` and `tags[pos(b)] == k + 1`; otherwise unlink `b` from list `k`, clear its tag, and continue with `(m, k + 1)`. Then set `tags[pos(pfn)] = k + 1` and push the block on the head of list `k`. Inside the loop a position is `bases[r] + (pfn - start_pfn(r))`, so each level is O(1).
- `allocate_run(n)`: `k = ceil(log2(n))`. If `nonempty >> k` is zero, `NoFramesAvailable`. Otherwise take the head of the lowest non-empty order `j >= k` (unlink, clear the tag), `insert_range` the tail `[start + n, start + 2^j)` if there is one, and subtract `n` from `free_pages`. Return `[start, start + n)`. `insert_range` itself never touches `free_pages`; its callers do.
- `allocate_run_below(n, ceiling)`: the same, for a block whose first `n` pages end at or below `min(ceiling, limit)`. First try the head of each non-empty order `j >= k`. If none qualifies, scan the tags upward from the lowest allocator page, one initial range after another: at a free block of order at least `k` that qualifies, take it; at a smaller free block skip its pages; otherwise step one page; stop at the ceiling. The scan is linear in the allocator pages below the ceiling. Its callers after growth are VT-d's pool at boot, whose ceiling is normally above all of RAM, so the first try answers.
- `free_run(range)`: `InvalidPageRange` and `OutsidePhysicalLimit` as today; `InvalidFrame` unless the range lies inside one initial range; `DoubleFree` if any page of it is free, which is decided exactly by two checks: no tag in `[pos(start), pos(end))` is non-zero (read eight tags at a time where aligned), and for each order `k` from 1 to 40 the aligned page `h = pfn & !((1 << k) - 1)`, when `h < pfn` and `h` is inside the range's initial range, does not carry tag `k + 1`. Then `insert_range`, and add the pages to `free_pages`.
- `largest_free_pages()`: 0 if `nonempty` is 0, else `1 << (63 - nonempty.leading_zeros())`. `available_frames()`: `free_pages`. `overlaps_free(range)`: the two `DoubleFree` checks.
- `adopt_buddy(tags, links, bases) -> Result<(), (…)>` replaces `adopt_free_list`: it refuses (returning the slices) unless this is the first adoption, `tags.len() == links.len() ==` the initial frames, that count is below `u32::MAX`, and `bases.len() ==` the number of initial ranges. It fills `bases`, then calls `insert_range` for each range of the boot free list in order, sets `free_pages` to their total, and sets `buddy`. Nothing in it can fail after the checks.

Before adoption every one of these runs today's code, unchanged.

**Costs.** Allocation and merging are bounded by the 41 orders, whatever the fragmentation: an allocation is one mask test, one unlink and at most 40 tail blocks; a free is at most 80 blocks of at most 40 merge steps, plus one byte read per page freed. `largest_free_pages` and `available_frames` are O(1). The M1 bound no longer limits anything after growth: a free cannot run out of list entries, because each page has its own.

**The manager** (`frame_roles.rs`, `manager.rs`).
- `RoleTableLayout` drops `ranges_offset` and `ranges` and gains `links_offset`, `bases_offset`, `bases` and `tags_offset` (tags last; every offset stays 8-aligned through the existing `after` helper). `grown_layout` sizes `links` and `tags` by `starts` and `bases` by the initial range count. The clause that kept the grown free list longer than the boot list (`.max(RANGE_CAPACITY + 1)`, §5.3a D1) and `adopt_storage`'s `layout.ranges > RANGE_CAPACITY` test go with the list.
- `adopt_storage` carves the three new parts inside its existing unsafe block and calls `adopt_buddy` where it called `adopt_free_list`. Its rule stands: every check before any change, and on an error the grant comes back with the manager as it was. So `adopt_buddy`'s refusals must all be reachable before `roles.adopt` runs: check them first.
- `take_run`, `free_chain`, the index's takes and frees, `allocate`, `allocate_below` and `cancel` do not change: they call the same allocator methods.
- `lib.rs` logs one more boot line next to `frame-role slots=`: the free pages and the largest free order at adoption.

**What changes in behaviour.** After growth, allocations no longer come lowest address first: they come from the most recently freed block of the smallest sufficient order. Nothing read for this design depends on low addresses without asking for a ceiling; the review checks that again (DMA without an IOMMU is the place to look). A backing in unfragmented memory may have a few runs where it had one, because a run cannot be longer than the largest aligned block; the count is bounded by about twice the number of orders involved, and step 3's index removes the cost. No ABI change.

**Tests (host).** All behaviour tests; none reads source.
1. *The buddy alone* (`physical/tests.rs`, storage from leaked vectors as `frame_roles/tests.rs` does). Seeding: a boot free list with unaligned ranges becomes the expected set of maximal aligned blocks (a test-only iterator over free blocks in address order). Allocation: exact length, tail returned, `available_frames` and `largest_free_pages` follow. Freeing everything in a different order restores the seeded block set. `DoubleFree` for the same block, for a page inside a free block and for a range containing a free block, each leaving the state unchanged; `InvalidFrame` for a range outside or across initial ranges. No merge across two initial ranges whose pages would pair as buddies. `allocate_run_below`: a block below the ceiling is found by the first try and by the scan; a refusal changes nothing. Exhaustion: single pages until `NoFramesAvailable`, the total equal to the initial frames. `page_position` gives the same answers before and after adoption.
2. *A model test.* A fixed-seed generator (a small LCG written in the test; no new crate) drives a few thousand allocations and frees of mixed sizes over three initial ranges of a few thousand pages against a `Vec<bool>` model. After every operation: `check_buddy` holds, `available_frames` matches the model, no returned run overlaps a live one, and `largest_free_pages` equals the largest aligned free block the model computes.
3. *The manager after growth* (`frame_roles/tests.rs`). The growth tests keep their meaning with the new layout. `the_grown_free_list_holds_more_holes_than_the_boot_list` becomes a test that a grown manager survives far more simultaneous holes than the inline list could hold (single pages allocated, every other one freed, `check_invariants` after each phase). `growth_succeeds_when_the_boot_free_list_is_longer_than_the_grown_bound` loses its premise and is replaced by growth on a small machine (the same sizes) simply succeeding.
4. *Chains and indexes on the buddy allocator.* The existing chain and index tests assert first-fit addresses and stay as boot-phase tests, untouched. New grown-phase tests with assertions that hold for either allocator: a backing of `n` pages resolves every page through a cursor to distinct frames inside allocator RAM, and cancelling it restores `available_frames` and the free block set; a request larger than the largest free block succeeds in several runs whose lengths never increase along the chain; running out of memory mid-backing frees every run taken; an on-demand backing commits scattered pages and a stepped release returns every page and node; `check_invariants` holds throughout.
5. Each new test is shown to fail against a real fault before it is trusted: at least the merge across initial ranges (drop the range check), the tail return (drop it), and the descendant double free (drop the tag scan).

**Checks.** The four kernel commands (`host test -p deepwyrm-kernel --no-fail-fast`, `xtask clippy` with the ratchet unchanged, `xtask kernel-check`, `fmt --check`); then from Wyrmroot `dev-boot --check --smp --sdk` and one boot on one CPU against the lane. Production runs the buddy allocator for everything after growth, so those boots exercise it under every probe; the worker reports the new boot line and the step report's lines beside a boot of the base revision.

**Not in this step.** The shape and size of `RoleSlot`, and the grown table still being one contiguous run found first-fit by the boot allocator (step 2, which also decides how a table in several pieces is carved). The object index (step 3). Compaction (step 4). Any minimum or preferred run alignment for 2 MiB pages (later, §2).

**For the coordinator's review after the build.** Double and partial frees at the allocator; merges across ranges; position arithmetic and the `u32` position limit; `adopt_storage` staying all-or-nothing; the tail return; a consumer that assumed low addresses; and the cost of `free_run`'s tag scan for one very large run inside a stepped call.

**As built (2026-11-15).** Mike approved the design ("Approve, build it"). Deepwyrm `a7b15e3` (the allocator) and `1aeb551` (the range lookup, below), both signed, by an Opus worker from this design; reviewed by the coordinator, who also did the security review and re-ran the checks and boots. Main was fast-forwarded to `1aeb551` and the lane retired. Wyrmroot `1dc2efe` and the SDK `56eb579` are unchanged; `abi/` and `crates/` are untouched.

- *Built as designed*, with these additions. The buddy code is a module of its own, `memory/physical/buddy.rs`, with no `unsafe`. `accepts_buddy_storage` is the one statement of what adoption refuses, called by `adopt_buddy` and by `adopt_storage`'s checks, so `adopt_storage` stays all-or-nothing by construction. `overlaps_free` takes any range and clips it to each initial range. `check_buddy` reports any violation as `InvalidFrame`, which the manager maps to `InvariantViolation`. Seeding clears the tags and links again although `carve` has written them: a second linear write at boot.
- *One change to the design, found by measuring.* The design made the page-position lookup a binary search over the initial ranges. The page walk makes that lookup three or four times for every page a map or protect touches (`table_identity` through the start index), and the old scan had usually hit in the first or second range. In boots interleaved with the base, a map step was 25 to 35% slower and a protect step about 45% slower at `a7b15e3`. With the old linear scan put back (a scratch commit, since deleted) both fell below the base, which confirmed the cause. `1aeb551` replaces the search with *hints*: one entry for each granule of address space (1 GiB, or larger so that at most 4,096 granules reach the last range's last byte), naming the first initial range that can hold an address in that granule. A lookup starts there and walks upward over the ranges sharing the granule. The hints are a fourth part of the buddy storage and a sixth invariant (I6). §5.3a's R5 is closed by this, not by the binary search.
- *Review and security review* (coordinator, Claude Mythos 5.2, 2026-11-15, of `b3ff9bf..1aeb551`; the author was the worker). No defect found. Read in full: `buddy.rs`, and the diffs of `physical.rs`, `frame_roles.rs` and `manager.rs`. Checked: a free of a page already free is refused in all three shapes (the same block, a page inside a free block, a range containing or ending inside one); no merge leaves an initial range, since the range test comes before any position is computed; positions fit `u32` because adoption refuses a page count at or above `u32::MAX`; the tail return cannot lose or double-count pages; every refusal precedes any change; `adopt_storage` checks the buddy storage before it moves anything. Nothing depends on low addresses after growth: device DMA goes through IOMMU domains with their own address ranges, and the callers that need a ceiling ask for one. `check_invariants` is not on a runtime path. Risks kept, all Low: `allocate_run_below`'s scan is linear in the pages below its ceiling (boot-only callers); seeding trusts that a boot free range lies inside one initial range (the boot list merges touching ranges, so initial ranges never touch; a violation would fail `check_buddy`, not corrupt memory).
- *Tests (host).* 1,418 kernel tests pass. New: 17 tests of the buddy allocator and its lookups, among them a 4,000-step model test that checks every result and every refusal against a reference model, and lookups compared with the plain linear definition over four layouts (one above 4 TiB); four tests of chains and indexes on a grown manager; the two growth tests adapted. The worker showed tests failing with the range test on merges removed (20 tests), the tail return removed (13), the tag scan removed (2), and the hints given a wrong definition (2 to 3).
- *Checks (coordinator, at `1aeb551`).* `host test -p deepwyrm-kernel --no-fail-fast` exit 0 with 1,418 passed; `xtask clippy` exit 0, ratchet unchanged (236 and 87); `xtask kernel-check` passed; `fmt --check` clean.
- *Boots (development tier, QEMU TCG, `dev-boot --check --smp --sdk`, Wyrmroot `1dc2efe`).* Every boot passed with no panic: seven at `a7b15e3` (six `--smp`, one on one CPU), two on the scratch commit with the linear scan, and at `1aeb551` three `--smp` and one on one CPU, among them the coordinator's `.tmp/dev-boot/1794779257426584088`. At takeover the kernel logs `frame-role slots=506570` and `buddy free-pages=490427 largest-pages=131072` (a largest free block of 512 MiB in the 2 GiB guest).
- *Step times, base `b3ff9bf` against `1aeb551`, three interleaved pairs* (mean microseconds per step, `call-total-us / call-steps`; base runs `…8535415570785`, `…8741337174605`, `…9160746312697`; buddy runs `…8634743713200`, `…8839580569639`, `…9257426584088`; host load 1 to 4):

| Call | Base | Buddy with hints | |
|---|---|---|---|
| eager create | 5,609 to 5,978 | 1,808 to 1,976 | about 3 times faster |
| map | 2,020 to 2,332 | 2,077 to 2,152 | the same |
| protect | 3,003 to 3,052 | 2,553 to 2,722 | 10 to 16% faster |
| unmap | 2,016 to 2,067 | 1,803 to 1,838 | about 10% faster |
| commit | 865 to 935 | 948 to 996 | 7 to 10% slower (§9) |

- *Corrected 2026-11-15 (§12.5).* The table above and the measurement behind the hints compare builds by QEMU wall time, which §12.5 shows cannot do that. Counted in instructions, the hints are worth about 1% on a map or protect step, not 25 to 45%; putting the linear scan back did not "confirm the cause", because that build differed in code placement too. The hints stay: they bound the lookup and cost nothing measurable. Eager create is not 3 times cheaper in instructions (it is 4% dearer); the wall-time gain is real on this host but its cause is not shown.
- *Not shown.* Hardware times: these are QEMU TCG. A machine with fragmented memory: the check boots never fragment the allocator much, so the bounded costs rest on the algorithm and the model test. The cost of `free_run`'s tag scan for one very large run, and of `allocate_run_below`'s scan, were not measured. A layout with many initial ranges in one granule exists only in host tests.

### 12.3 Step 2a: a smaller role slot: design (2026-11-15; approved by Mike the same day; built with §12.6's revision and merged: see "As built" in §12.6)

Read for §12.3 and §12.4, at Deepwyrm `fcec7d2`: `memory/frame_roles.rs` (every type), `frame_roles/manager.rs` (every access to a slot, a mark, a table count, a generation and the free-slot stack, found by grep and read in context: construction, `occupy`, `replace_record`, `vacate`, `next_slot`, `free_slot`, the kernel-image staging, the empty-hierarchy proof, `validate_staged_table`, `root_slot_of`, `identity`, `slot`, `validate_owner`, `grown_layout`, `adopt_storage`, `check_invariants`, `dynamic_slot_at`, `validate_external_pages`), the slot accesses in `chain.rs` and `index.rs`, the index's link types, `memory/growable.rs`, `physical/buddy.rs` (all, as merged), and `grow_frame_roles` in `arch/x86_64/mm/activation.rs`. Not read line by line: the rest of `manager.rs`. The design does not depend on it, because every write of a record goes through three functions (`occupy`, `replace_record`, `vacate`) and the design changes those.

**What the slot costs today.** `RoleSlot` is 80 bytes: the record 64 (a 16-byte range and a 48-byte role), the proof mark 8, the generation 4, the table count 4. The role is 48 bytes because of one variant, `PageTable`, which stores an owner key and an optional parent identity with a 64-bit manager domain in each, though every identity in the table belongs to this manager. The mark and the table count are used only on committed page tables. Beside the slots, the free-slot stack costs 4 bytes per slot. With step 1 the grown table is 97 bytes per allocator page (2.37% of RAM).

**Decisions.**

1. *A stored form and a logical form.* The code keeps working with today's `RoleRecord` and `FrameRole`. The table stores a compact `RoleSlot` of 48 bytes and converts at the accessors. So the logic of chains, indexes, tables and proofs does not change; only how a slot is read and written does.
2. *What the stored form drops.* The manager domain inside records (it is this manager's, checked where the value enters). The range's end (a start and a page count give it; a count fits 32 bits because the allocator has fewer than 2^32 pages, and an external role longer than that is refused with `Capacity`). The `Option` around the record (a free slot has a page count of zero). The mark and the table count as slot fields: they move into the stored page-table variants.
3. *No free-slot stack.* Free slots are linked through themselves: a free slot's `start` holds the next free slot plus one. The order of use is exactly today's (slot 0 first at boot; after growth the new slots lowest first, above the boot table's free ones), so issued slot numbers do not change.
4. *The duplicate-root check stops scanning the table.* Today every PML4 commit, which is every address space created, scans every slot for another PML4 of the same owner: 506,570 slots in the 2 GiB guest and one per page of RAM on a large machine. The slots of PML4 level (candidates and committed roots) are instead kept on a singly linked list threaded through their stored variants, and the check walks that list, which is as long as the number of address spaces.

**Data** (`frame_roles.rs`).

```rust
/// One slot as stored: 48 bytes (asserted at compile time).
#[derive(Clone, Copy)] #[repr(C)]
struct RoleSlot {
    generation: u32,
    /// The run's pages; 0 if the slot is free.
    pages: u32,
    /// The run's physical start; in a free slot, the next free slot plus one (0 = none).
    start: u64,
    role: StoredRole,
}

/// A role as stored: 32 bytes (asserted at compile time). Identities and
/// owners are raw values in this manager's domain.
#[derive(Clone, Copy)]
enum StoredRole {
    Free,
    AllocatedUninitialized,
    Zeroed,
    BackingAllocated(ChainLink),
    ObjectBacking(ChainLink),
    ArchitectureBootstrap(ArchitectureBootstrapKind),
    /// A PML4 candidate; `next_root` is the next slot of the root list plus one.
    RootCandidate { owner: u64, next_root: u32 },
    TableCandidate { owner: u64, level: TableLevel },
    /// A committed PML4.
    Root { owner: u64, mark: u64, tables: u32, next_root: u32 },
    /// A committed table below a PML4; `parent` is its parent's raw identity.
    PageTable { owner: u64, parent: u64, mark: u64, tables: u32, level: TableLevel },
    External(ExternalFrameRole),
    ExternalImmutableModule { module_index: u32 },
    ExternalDeviceMmio,
    RoleTableStorage,
    IndexRoot(IndexRootLink),
    IndexNode(IndexEntryLink),
    ObjectPage(IndexEntryLink),
}
```

The manager loses `free_slots` and gains `first_free: u32` and `first_root: u32` (slot plus one, 0 = none); `free_slot_count` stays as a count. If the compiler does not lay `StoredRole` out in 32 bytes, the assertion fails the build and the worker stops and reports; the design does not fall back to a larger slot silently.

**Accessors** (`manager.rs`; the only code that touches a `RoleSlot`'s fields).

- `slot_view(slot) -> SlotView { generation, record: Option<RoleRecord>, mark, tables }` unpacks one slot: the range is `start .. start + pages × 4096`; `Root` unpacks to `PageTable { owner, level: Pml4, parent: None }`, `RootCandidate` to `TableCandidate { owner, level: Pml4 }`, and owners and parents get this manager's domain back. `mark` and `tables` are zero unless the slot is a committed table. Every `self.roles.as_slice()[slot]` read becomes this.
- `slot_views()` iterates all slots as `(slot, SlotView)`, for the scans that remain (`check_invariants`, the chain and index checks, `validate_external_pages`, `dynamic_slot_at` before growth, the start index's rebuild at adoption).
- `store(slot, generation, Option<RoleRecord>)` is the one writer of a record, called by `occupy`, `replace_record` and `vacate`. It packs the record and keeps three things right by comparing what the slot held with what it will hold:
  - *mark and table count:* kept when a committed table stays a committed table, zero otherwise (today `occupy` and `vacate` zero them and `replace_record` keeps them, which is the same thing);
  - *the root list:* a slot that becomes a PML4 candidate or root is pushed on the list; one that stops being either is unlinked by a walk from `first_root`; one that goes from candidate to root keeps its link;
  - *the free list:* `vacate` pushes the slot unless its generation is spent, and `occupy` pops it, still asserting that it is the first free slot.
  Packing refuses what cannot be stored, by a panic that names it, since each is a kernel bug and not an input: an owner or a parent of another domain, a committed table below PML4 with no parent, a PML4 with one, a page count above `u32::MAX` on a dynamic role. Before the build the worker lists every place a record with an owner or a parent is created and shows that each validates the domain first (`validate_owner`, `slot`); if one does not, it stops and reports.
- `set_mark(slot, epoch)`, `set_tables(slot, count)`: write the field of a committed table; on any other slot they panic (the callers have validated the table).
- `free_slot(depth)` walks `depth` links from `first_free` (depth is at most 2, in the kernel-image staging) and returns the slot and its next generation, as today.
- The duplicate-root check in `validate_staged_table` walks the root list and returns `DuplicateTableRoot` if a slot other than the staged one has the same owner.

**Growth.** `RoleTableLayout` loses the free-slot stack. `adopt_storage` links the new slots onto the free list in the order above instead of filling the stack. The root list needs no rebuilding: it lives in the slots, which are copied. The grown table becomes 48 + 4 (start index) + 8 + 1 (buddy) = 61 bytes per allocator page, 1.49% of RAM, from 97 (2.37%) now and 104 before M7.

**Invariants added to `check_invariants`.** The free list reaches exactly the free slots whose generation is not spent, each once, and `free_slot_count` is its length. The root list reaches exactly the slots of PML4 level, each once. No owner has two slots on the root list.

**Tests (host, behaviour).** Every existing test passes unchanged except those that construct a `RoleSlot` or read the free-slot stack directly, which move to the accessors. New: a record of every role kind survives a store and a read unchanged, with ranges at the limits (one page; exactly `u32::MAX` pages stored; one more refused on a dynamic role); a table's mark and count survive a role change from table to table and are zero after any other; slots are issued in the same order as before, at boot and after growth (compare slot numbers against a recorded sequence produced by the code before this change, kept as literal numbers in the test); a spent generation retires its slot and the free list skips it; the kernel-image staging still sees the three next slots; a second PML4 for an owner is refused whether the first is a candidate or committed, and accepted after the first is reclaimed; the root list survives growth; `check_invariants` fails on a corrupted free list, a corrupted root list and two roots of one owner. Each new check is shown to fail against a real fault (at least: the mark dropped on a table-to-table change, the root not unlinked at reclaim, the free list pushed in the wrong order at growth).

**Checks and measurement.** The four kernel commands; then three interleaved pairs of `dev-boot --check --smp --sdk`, base against this, and one boot on one CPU. Report the mean step time of map, protect, unmap, commit, create and teardown, the check's seconds, and the `[memory]` lines. Expected, to be confirmed or refuted by the numbers: commit no slower than the base of step 1 (a commit now pops a list and writes 48 bytes where it read a stack and wrote 80), and process creation faster (no table scan). If map, protect or commit is more than 5% slower in all three pairs, stop and report.

**Not in 2a.** Where the table lives (2b). The start index (it stays). External roles' own scan at boot.

### 12.4 Step 2b: the grown table in pieces: design (2026-11-15; approved with step 2; built after 2a with §12.8's notes, and not merged: it fails the stop rule, see §12.9)

**The problem (§9 R1).** The grown table is one contiguous run, found first-fit at boot: 1.49% of RAM after 2a, about 950 MiB at 64 GiB. A memory map without such a hole stops the boot.

**Decisions.**

1. *Fixed-size chunks, the same for every array.* The four arrays that grow with memory (slots, start index, buddy links, buddy tags) are each cut into chunks of 2^`shift` entries, and an entry is found by `index >> shift` and `index & mask`: one more load than a slice, no search. `shift = max(15, bits(slots - 1) - 6)`, so no array has more than 64 chunks. Considered and not taken: one piece per initial range (free for lookups by address, but the buddy lists link pages by position and the slots are not per page), and a virtually contiguous mapping (no cost in the accessors, but new kernel page tables and changes to the activation proofs).
2. *One run per chunk group.* Group `k` is one contiguous run holding chunk `k` of each array (61 bytes per entry): 2 MiB at the smallest shift, 32 MiB at 64 GiB. A small *directory* run holds the four arrays of chunk slices, the buddy's `bases` and its `hints`. So growth allocates at most 65 runs. A group is less than 1/32 of the table, 0.05% of RAM. Only a map whose ranges are nearly all smaller than that could fail to hold the groups, and the sanitizer's limit of 128 usable ranges rules it out: such ranges together hold under 7% of RAM, and the rest lies in ranges that each hold several groups.
3. *Staged, then adopted at once.* `grow_frame_roles` allocates and maps the parts one by one and hands each to the manager, which only records it; nothing is used until all are there. Then adoption checks everything and switches in one step that cannot fail. If any allocation fails first, the staged parts are freed and the manager is as it was. This keeps `adopt_storage`'s rule (every check before any change) without an array of grants on the boot stack.

**Data.**

- `memory/growable.rs` gains `ChunkedStore<T>`: `chunks: &'static mut [&'static mut [T]]` (every chunk full except possibly the last), `shift`, `len`; methods `len`, `get(index) -> T`, `get_mut(index) -> &mut T`, `set`, `iter`, and `segments(range) -> impl Iterator<Item = &[T]>` (the contiguous pieces of an index range, in order, for scans such as the buddy's tag scan). Out-of-range indexes panic, as a slice's do. `GrowableStore<T, N>` becomes the inline array or a `ChunkedStore`, with the same methods, so the manager's accessors from 2a call `get` and `set` and do not know which. Its module comment is rewritten (§9).
- `BuddyStorage` carries `tags` and `links` as `ChunkedStore`s; `bases` and `hints` stay slices. In `buddy.rs` every `self.tags[position]` and `self.links[position]` becomes `get`, `get_mut` or `set`; `any_tag` and the interior check of `check` take `segments`; the test-only block iterator uses `get`. Seeding no longer clears the tags and links: adoption has just written them (the double write noted in §12.2 goes).
- The start index becomes a `ChunkedStore<u32>`.
- The manager gains a fixed array of staged parts, `[Option<StagedPart>; 65]`, where a part is its run's identity and range, its base address and its length.

**Protocol** (`manager.rs`, `activation.rs`).

- `growth_plan() -> Result<GrowthPlan, FrameRoleError>` replaces `grown_layout`: the slot count (boot slots plus one per allocator page), the page count, the shift, the number of groups, and for each part its pages and the offsets of its arrays inside it (8-aligned, as today). Part 0 is the directory.
- `stage_growth_part(plan, index, grant, base) -> Result<(), GrantTransitionError<AllocationGrant>>` records one part. It refuses a part out of order, a run shorter than the part, a base that is not 8-aligned, and any part once the table is grown. The run keeps the role it was allocated with.
- `adopt_storage(plan)` requires every part staged and the buddy storage acceptable (2a's and step 1's checks, restated for the chunked arrays), then, with nothing left that can fail: carves the directory and each group, writes every element, copies the boot slots to the same indexes, links the new slots onto the free list (2a), gives every part's run the permanent `RoleTableStorage` role, adopts the buddy storage, and rebuilds the start index.
- `abandon_growth()` frees every staged run and clears the staging; the manager is as before the first part.
- `grow_frame_roles` loops over the plan's parts: allocate (`roles.allocate`), take the direct map's address, stage; on any failure abandon and return the error (the boot then panics as it does today). Then adopt.

Every `unsafe` block added carries its `SAFETY` comment; the count of undocumented blocks does not rise. The carving stays in one helper.

**Invariants added.** Every chunk but the last of an array has 2^`shift` entries, and the lengths sum to the array's length. The `RoleTableStorage` runs are exactly the staged parts. The buddy's and the manager's existing invariants are checked through the chunked accessors.

**Tests (host, behaviour).** `ChunkedStore`: `get`, `set`, `iter` and `segments` agree with a plain vector over lengths below, at and above chunk boundaries, with a last chunk that is short and one that is full. The buddy tests and the model test run on storage cut into several small chunks (a test-only shift well below 15), so every scan crosses chunk boundaries; they must pass unchanged in what they assert. Growth: a manager grown from a plan with several groups passes the grown-phase tests of §12.2; staging refuses each bad part; a failure at each position in the sequence, followed by `abandon_growth`, leaves `available_frames`, the free blocks and `check_invariants` as before the first part; growth succeeds on a boot map whose largest free range is smaller than the whole table but larger than one group, which fails on the code before this change. Each new check is shown to fail against a real fault (at least: `segments` dropping the piece after a boundary, the abandon leaving one run staged, a group one entry short).

**Checks and measurement.** As for 2a, base against this, with the same stop rule at 5% on map, protect and commit: the extra load on every slot and start-index access is the cost to watch. The `[memory]` lines gain the shift and the number of groups.

**Not in 2b.** A slot per page no longer indexed through the start index (a larger redesign, with the allocator's metadata folded into it; a candidate for a later stage, not scheduled). External roles' boot-time scans.

### 12.5 Measuring by instruction count (2026-11-15)

**Why.** Step 2a's worker stopped twice at the 5% rule: `b63aac0` and then `8379b6d` both showed map and protect steps tens of percent slower than the base in `dev-boot` boots. Three experiments then showed the instrument, not only the change, was moving. A copy of 2a padded so that every table had the base's size and layout was as slow as 2a. Every backing was a single run in both builds, so fragmentation was not the cause. And 2a with a 31-line diagnostic patch added ran *faster* than the base (map by 22 to 35%, protect by 16 to 20%). So the mean wall time of a step under QEMU TCG shifts by tens of percent between builds whose code merely sits at different addresses (presumably how TCG chains translated blocks across pages; not shown), on top of host load. It cannot compare two builds, and the 5% stop rule could not be applied with it. KVM is not available to this account (`/dev/kvm` is `root:kvm`), so hardware timing is not either.

**The instrument.** Mike, 2026-11-15: "Add icount mode". Wyrmroot `658a85f` (signed; by an Opus worker from the coordinator's design; the coordinator read the diff and re-ran `xtask test fmt`, `clippy`, `unit` and the boots below) adds `dev-boot --icount`: QEMU runs with `-icount shift=0`, so guest time is one nanosecond per guest instruction and the kernel's step report counts instructions. The check's host-side waits are four times as long in this mode, its pass line ends in `icount=1`, and in every mode it prints each call's mean step (`step means us …`, or `kinstr`, thousands of instructions, under icount; the line rounds down, so the figures below come from the raw totals).

- *What it measures.* Guest instructions executed in a step. Not time: caches, TLBs and branch prediction do not exist in it, so a change that trades instructions for a smaller footprint gets no credit, and nothing here is a hardware time.
- *Repeatability.* Two boots of the same build (main, below) agree to five digits on protect and finalize, within 0.2% on commit and 0.4% on unmap. Map differs by 3% and create by 1%: their step counts depend on where the probes' kills land, so they are a slightly different workload each boot.
- *One CPU only for now.* With four CPUs the kernel halts under icount (§9).

**Five builds, one CPU, `dev-boot --check --icount --sdk`, Wyrmroot `658a85f`** (thousands of guest instructions per step, `call-total-us / call-steps`; runs under `.tmp/dev-boot/`: `1794801079305142726`, `1794801356941370646`, `1794800522172216234` and `1794801935986692868`, `1794801635804416926`, `1794800792816505248`; a plain one-CPU check of main also passed, `1794800398601458793`):

| Call | Before M7 (`b3ff9bf`) | Buddy, binary search (`a7b15e3`) | Main: buddy with hints (`1aeb551`), two boots | 2a first (`b63aac0`) | 2a (`8379b6d`) |
|---|---|---|---|---|---|
| map | 882 | 888 | 876, 903 | 1,442 | 1,048 |
| unmap | 2,371 | 2,223 | 2,200, 2,208 | 3,784 | 2,540 |
| protect | 2,992 | 3,046 | 3,007, 3,007 | 5,385 | 3,518 |
| fill-in | 4.68 | 4.75 | 4.66, 4.64 | 4.57 | 4.57 |
| commit | 1,123 | 1,200 | 1,190, 1,188 | 1,553 | 1,322 |
| eager create | 1,159 | 1,202 | 1,202, 1,212 | 1,199 | 1,170 |
| teardown | 110.7 | 110.2 | 111.0, 111.2 | 119.7 | 109.6 |
| finalize | 635 | 783 | 737, 737 | 1,260 | 953 |

**What this corrects.**

- *Step 1's hints (§12.2).* Between the binary search and the hints, map and protect change by about 1%, unmap by 1%, finalize by 6%. The 25 to 45% that §12.2 reports was the instrument.
- *Step 1's cost.* Against the kernel before M7, the buddy allocator with hints costs 6% more instructions on a commit step, 4% more on an eager create step and 16% more on a finalize step (cause not measured), and 7% fewer on an unmap step. Map and protect are unchanged. §12.2's "about 3 times faster" create and "10 to 16% faster" protect are wall-time figures and are withdrawn as comparisons. What step 1 was built for, allocation whose cost does not grow with the number of free ranges, is not exercised by these boots, which barely fragment memory.
- *The stop rule.* From here on, "5% slower" in this stage means guest instructions per step under `--icount`, one CPU, with a second boot of the base to show the spread.

**Step 2a by this measure.** It is built (lane `lane/m7s2a-slot`, `b63aac0` and `8379b6d`, by an Opus worker; 1,441 host tests pass; the coordinator read `slot.rs` and the whole diff of `manager.rs` against §12.3 and found no defect) and **not merged**. The first commit read every slot through a full unpack; the second added narrow readers (`live_generation`, `record_at`, `table_at`), which took map from 62% over the base to 18%, and protect from 79% to 17%. What is left at `8379b6d`, against main: map 16 to 20% more instructions per step, unmap 15%, protect 17%, commit 11%, finalize 29%; create 3% fewer. In return the grown table is half the size: the 2 GiB guest has 4,488 more free pages after growth (17.5 MiB, 0.9% of its RAM). That is well past the stop rule, so 2a waits. Next: count instructions per role-manager function on both builds (a throwaway diagnostic in lanes `lane/m7-diag-base` and `lane/m7-diag-2a`), then a revised design for the readers and the writer, or a decision by Mike that the footprint is worth the instructions.

### 12.6 Step 2a, revision 3: where the instructions go, and the readers and writers that remove them (2026-11-16)

**Counted per function.** An Opus worker put a throwaway probe around every role-manager function the stepped calls reach (lanes `lane/m7-diag-base` at `5417329` and `lane/m7-diag-2a` at `8379b6d`; never merged). Under `--icount` the guest's TSC advances one per instruction, so the probes count instructions. Four one-CPU boots, all passing: `.tmp/dev-boot/1794827525617251592` and `…7818864820641` (the build that leaves the smallest readers unprobed, used below), `…8128093426464` and `…8452999589495` (everything probed). The probes change inlining, so their per-step totals differ from §12.5's; they show where the cost is, not its exact size.

- *It reconciles.* The role functions' own instructions account for 99 to 109% of 2a's extra cost per step on map, unmap, protect, commit and finalize. Call counts per step agree between the builds within 2%: 2a calls nothing more often, each call costs more. The allocator is unchanged (284 per allocation, 682 to 686 per free).
- *Reading a whole record.* `record()` unpacks the stored role into a `FrameRole` (about 70 instructions) for callers that then look at one field. Per call, base against 2a: `index_root` 36 and 109, `index_entry` 58 and 136, `resolve_at` 104 and 176, `chain_run` 69 and 140, `free_index_slot` 66 and 123. These are 75 to 100% of the extra cost of a map, unmap or protect step and about two thirds of a commit or finalize step.
- *Writing a slot.* `occupy` 117 and 244, `vacate` 74 and 238: `store` is general (it compares the old and the new role to keep the counts and both lists right), and `vacate` first unpacks the record it is about to drop. This is the rest of commit (512 occupies a step) and finalize (about 500 vacates a step).
- *Already right.* The table lookups `8379b6d` gave narrow readers cost 5 to 9 instructions more than the base per call; `start_position` and `dynamic_slot_at` are slightly cheaper than the base.

**Design.** The slot layout, the lists and every result stay as §12.3 has them. Only how the hot paths read and write changes. `slot.rs` stays the only code that names `StoredRole` or touches a slot's fields.

1. *Readers that build no `FrameRole`* (in `slot.rs`, `#[inline]`, each matching on the stored role once and listing every variant):
   - `run_at(slot) -> Option<PageRange>`: the run of a live slot.
   - `head_kind_at(slot) -> HeadKind`, a fieldless enum `ObjectBacking | BackingAllocated | DeviceMmio | ImmutableModule | IndexRoot | Other` (`Other` for every other role and for a free slot).
   - `chain_at(slot) -> Option<ChainFacts { range, source }>` with `ChainSource::{Allocated(ChainLink), Backing(ChainLink), Module, Device}`; `None` for any other role.
   - `index_root_at(slot) -> Option<(PageRange, IndexRootLink)>` and `index_entry_at(slot) -> Option<IndexEntryFacts { range, node: bool, link: IndexEntryLink }>`.
2. *Their users.* `index_root` and `index_entry` return the range in place of the record (their callers read only `range`); `resolve_at`, `object_segments` and `release_chain` match on `head_kind_at`; `chain_run` on `chain_at`; `free_index_slot` uses `run_at`. Each keeps its checks and its errors exactly: the same error for the same input, in the same order. `record()` stays for the paths that are not hot (table staging, growth, the checks).
3. *Writers.* `occupy` of a role that is not of PML4 level writes the four fields in place after asserting the slot is free and at the head of the free list; `vacate` of a slot that is not of PML4 level reads its start, page count, generation and whether its role is dynamic (`StoredRole::is_dynamic`, the same truth table as `FrameRole::is_dynamic`), clears the start index, and writes the page count, the role tag and the free-list link in place, retiring the slot instead when its generation is spent. A slot of PML4 level, before or after, takes `store` as now, and so does `replace_record`. `store` remains the definition: the fast paths must leave exactly what it would.
4. *`index_memory` (§9).* `from_boot_map_in` writes the field, and ends with a destructuring of the manager that names every field, so a field added later without a write there does not compile. The constructor exists only for the kernel target, so there is no host test of it; the commit says so.

**Tests (host, behaviour).** Every reader against `record_at` for a slot of every role kind, a free slot and a retired one. The writers against `store`: two managers driven through the same long generated sequence of occupies, vacates and replacements over every role kind, PML4 candidates and roots and a spent generation included, one through `occupy`/`vacate` and one through `store` with the start index set by hand, compared slot for slot and list for list after every operation, and `check_invariants` on both. The index and chain tests that exist pass unchanged. Each new test is shown to fail against a real fault (at least: a fast vacate that does not push the free list, a fast occupy that keeps a stale table count, a reader that accepts the wrong role).

**Measured the same way as §12.5,** one CPU, main and the lane each booted, means from the raw totals. The stop rule is 5% on map, unmap, protect, commit and finalize. Expected from the counts: 1 to 3% left on each. If commit stays over, the lever held back is letting the three hot callers hand `occupy` a stored role directly, which skips the pack.

**As built (2026-11-16).** Deepwyrm `c19513d` merges `lane/m7s2a-slot`: `b63aac0` and `8379b6d` (§12.3 as first built), then `64abb16` (item 4), `6801ea6` (items 1 and 2) and `b9fa1fa` (item 3), all by Opus workers (Claude Opus 5.5) from the coordinator's designs. The last three and the merge are unsigned (the key was locked after a reboot) and are re-signed before any push. `abi/` and `crates/` are untouched; Wyrmroot stays at `658a85f`.

- *Built as designed*, with these differences. The test of PML4 level sits in two new functions of `slot.rs`, `occupy_slot` and `vacate_slot`, which `occupy` and `vacate` call, so that file stays the only writer of a slot's fields. The in-place occupy asserts the slot is free, which `store` never checked. The new error-path tests sit with the chain and index tests, and the writer test in its own file, `slot_writer_tests.rs`. A live slot holding the free role, which no writer produces, would now answer `WrongRole` where it answered `InvalidGrant`. No caller of `index_root` or `index_entry` read more than the range.
- *Review and security review* (coordinator, Claude Mythos 5.2, 2026-11-15 and 2026-11-16, of `5417329..b9fa1fa`; the authors were the workers). No defect found. Read: `slot.rs` in full at `8379b6d` and its diff to `b9fa1fa`; the whole diff of `manager.rs`, `frame_roles.rs`, `chain.rs` and `index.rs`. Checked: every reader indexes with a slot number that `slot()` has bounds-checked, and an out-of-range index would panic, not read past the table; each narrow reader matches every stored variant by name, so a role added later does not fall into a default; the in-place writers leave the page count, the free-list link, the role tag and the count exactly as `store` does, the retired case included, and hand root-level slots to `store`; a vacated slot keeps its old payload bytes behind the free tag, which no reader looks at; errors and their order in the object and index paths are unchanged (the worker ran the new error tests against `8379b6d`'s code, where they pass). Page counts above `u32::MAX` are refused for external roles before anything is stored and cannot occur for allocator runs, since adoption refuses that much RAM. No `unsafe` was added outside the constructor's existing block. Risks kept, both Low: unlinking a root walks the root list, linear in the number of address spaces, at a root's retirement; `manager.rs` is 1,749 lines, past the 1,500-line guide, and is split when 2b reworks growth.
- *Tests (host).* 1,446 kernel tests pass (1,418 before 2a). For this revision: the five readers against `record_at` over every role kind, a free slot and a retired one; the object and index error paths; and the writers against `store` over 6,000 generated operations on a boot-sized and on a grown manager, compared after every operation. The worker showed each failing against a fault: a vacate that does not push the free list, an occupy that keeps a count, a reader that accepts the wrong role, an index entry of the wrong kind, a wrong dynamic flag.
- *Checks (coordinator, at `b9fa1fa`).* `host test -p deepwyrm-kernel --no-fail-fast` exit 0 with 1,446 passed; `xtask clippy` exit 0, ratchet 236 and 86 (87 before 2a); `xtask kernel-check` passed; `fmt --check` clean. The merge adds only this plan to that tree.
- *Boots (coordinator, development tier, Wyrmroot `658a85f`).* `dev-boot --check --smp --sdk` on four CPUs passed (`.tmp/dev-boot/1794831364380480664`); it logs `frame-role slots=506605` and `buddy free-pages=494914`, against 490,427 free pages before 2a: 17.5 MiB of the 2 GiB guest returned. Under `--icount` on one CPU, the lane (`…0839264752776`) against main before the merge (`…1099945121987`), thousands of guest instructions per step, with the worker's own pair beside it (`…0429261415463` against `…0158313865600`):

| Call | Main before 2a | 2a as merged | Difference | Worker's pair |
|---|---|---|---|---|
| map | 895.80 | 921.20 | +2.8% | −0.9% |
| unmap | 2,199.38 | 2,227.42 | +1.3% | +1.1% |
| protect | 3,007.06 | 3,125.05 | +3.9% | +3.9% |
| fill-in | 4.65 | 4.74 | +1.9% | +3.0% |
| commit | 1,189.51 | 1,137.89 | −4.3% | −4.7% |
| eager create | 1,201.61 | 1,188.05 | −1.1% | +0.6% |
| teardown | 111.11 | 110.96 | −0.1% | −0.1% |
| finalize | 737.01 | 709.70 | −3.7% | −3.7% |

- *Read with §12.5's limits.* Map and create move 1 to 3% between boots of one build, so only protect's 3.9% is a settled cost; nothing passes the 5% rule. These are instruction counts on one CPU, not times.
- *Not shown.* Hardware time, and with it whether the smaller table helps or hurts a real cache. A fragmented machine. The diagnostic lanes `lane/m7-diag-base` and `lane/m7-diag-2a` still exist with their unmerged commits; deleting them waits for Mike's word.

### 12.7 The BSP's timer re-arm must not stop the kernel: finding and design (2026-11-16; built and merged the same day: see "As built" at the end)

**What the diagnostic boot showed** (lane `lane/m7-diag-halt`, `f8b7c31`, cut from `c19513d`; `dev-boot --check --icount --smp`, run `.tmp/dev-boot/1794831654696256114`, `com1.log` lines 24 to 32 and `com1.cpu-state.txt`; the coordinator read both).

- The BSP halted in `time::live::halt_forever`, called from `service_current_rendezvous_latch` when `service_bsp_timer_request` returned an error. This is not the site of the two earlier boots (`arm_current_normal_quantum`). Both sites reach `reconcile_bsp_hardware_arm`.
- The error was `Faulted` from `reconcile_bsp_hardware_arm` after its eight tries. No clock sample, preparation or APIC write failed.
- In all eight tries the arm generation matched and the source revision had moved, by 1 or 2, between preparing the arm and rechecking it.
- The earliest deadline was the same in all eight tries (`deadline_ns=43062480489`). So none of the twelve source changes that made the BSP lose had changed what the timer should be armed for.
- The clock moved 0.07 to 0.72 ms between tries, 2.5 ms over the eight.
- The same build booted with four CPUs and no icount passed (`.tmp/dev-boot/1794832454642438870`, 68 s): 84,714 calls of the loop, 7 retries, none exhausted.

**Reading** (the coordinator's, from the code; the parts not shown are marked).

- Each try samples the clock, prepares the arm under the time lock, writes the BSP's local APIC timer with the lock dropped, then takes the lock again and compares the source revision. Every accepted change to a deadline source moves the revision: a registered, cancelled or replaced wait deadline or Timer on any CPU, whether or not the earliest deadline changes.
- The recheck therefore asks "did anything change" where the arm only needs "is anything now due before what I armed".
- Under icount QEMU runs the four CPUs in turn on one thread. The clock deltas say the other CPUs ran 70 to 720 thousand instructions inside each try. That the APIC write is where the BSP's turn ends is inferred, not shown.
- The two earlier boots logged nothing, so their error is not shown to be this one.
- *Real hardware: not shown either way.* The window is one APIC write. Programs on the other CPUs that register and cancel waits or Timers in a loop move the revision without any privilege, and a hypervisor that pauses the BSP's virtual CPU inside the window widens it as icount does. This is treated as a fail-stop that unprivileged code may be able to cause, and is fixed rather than measured.

**Design.** Four changes to the loop and one to the halt, all in `kernel/src/time/`.

1. *The recheck asks whether the arm still covers the sources.* An arm is kept when its generation is still the desired one and the earliest deadline now, computed under the lock from the same clock sample the arm was prepared with, is not earlier than the deadline the arm was prepared for. A change that leaves the earliest deadline where it was, or moves it later, no longer costs a try. A timer armed earlier than it now needs to be fires once with nothing due and is re-armed by the interrupt path, as it already is after any cancel made on another CPU. `PhysicalArmSequence` gains this check as a pure function of the intent and the earliest deadline; `is_current` and the revision stay for the APs' private timers and the stop intents.
2. *Exhaustion defers; it is not a fault.* After eight tries that each lost to an earlier deadline, the loop prepares an arm for "now" under the lock (the one-shot's smallest count, the shot a deadline already in the past gets today), writes it, and returns success with the outcome "deferred". That shot cannot be later than any deadline, so it needs no recheck. It raises the BSP's timer interrupt as soon as interrupts are open; that path expires what is due and runs the loop again. The loop does at most nine APIC writes per call. It can be made to defer again only by other CPUs registering a still earlier deadline inside every one of eight consecutive windows, and each such round still expires due deadlines and runs their wakes. Real failures (clock, preparation, APIC access, the wrong CPU) are returned as before, and their callers still roll back or halt.
3. *The loop moves to host-compiled code.* Today it is in `time/live.rs`, which builds only for the kernel target, so the fault had no behaviour test. The loop becomes a function in `time/arbiter.rs` over a small trait with four operations (prepare an arm, write it, say whether it still covers the sources, prepare the immediate arm); `live.rs` implements the trait over the time state and the BSP's APIC, taking the lock inside each operation and never across the write. The tries stay at eight.
4. *Two counters.* How many tries were lost and how many calls deferred, counted only on those two paths, and printed with the step report as one line (`timer-arm retries=<n> deferred=<n>`), gated as the report's other lines are. They are how a boot shows the change: under four ordinary CPUs retries should fall from 7 and deferred should be 0.
5. *The halt says why.* `time::live::halt_forever` takes a short constant reason, distinct per call site, and writes one error record (`halt reason=<reason>`) through the early-record path, which only tries the output lock, before `cli; hlt`. The other `halt_forever`, in `arch/x86_64/syscall/live.rs`, is scheduled in §9.

*Not changed.* `reconcile_ap_scheduler_hardware` keeps its eight tries and its fault: an AP's scheduler source is changed only on its own CPU, by code that runs with interrupts off (read, not proven), so nothing can move it inside the window. The time from the clock sample to the APIC write still delays the shot by that much, as before.

**Tests** (host, in `time/arbiter.rs`, driving the real `PhysicalArmSequence` and deadline queues through a test implementation of the trait whose write step lets a "peer" change the sources).

- *The regression test for the fault.* A peer registers a later deadline and cancels another inside every window, so the revision moves every try and the earliest deadline never does: the loop commits on the first try with one write. Before the fix this is the eight losses and `Faulted`.
- A peer registers an earlier deadline once: one retry, and the shot left in the hardware is the one for the earlier deadline.
- A peer registers an earlier deadline in every window: the outcome is deferred, there are nine writes, the last is the smallest count, and no error.
- A peer cancels the earliest deadline: committed without a retry (the arm is early, not late).
- A failing write and a failing preparation are returned as errors, on the first try and on the immediate arm.
- The cover check alone: a superseded generation fails; an earlier earliest deadline fails; an equal or later one passes.

**Checks and boots.** The four canonical checks. Then `dev-boot --check`, `--check --smp`, `--check --icount` and `--check --icount --smp`, one at a time. The last is the boot that failed; it is run twice. If it fails for another reason, that failure is recorded with its evidence and filed by cause, and this fix is judged on the first three boots and the tests. The one-CPU icount boot is compared with main's step means under §12.5's 5% rule, since every arm now computes the earliest deadline once more.

**As built (2026-11-16).** Deepwyrm `7892e55` (one commit by the Opus worker in `lane/m7-timer-arm`, from this design), merged to main as `18fed40`. Both unsigned: the signing key was locked; to be re-signed before any push.

- *What it is.* `PhysicalArmSequence::still_covers`; `reconcile_hardware_arm` over the trait `HardwareArmPort` in `time/arbiter.rs` (eight tries, then the immediate arm and the outcome `Deferred`); `BspHardwareArm` in `time/live.rs`, which carries each arm's clock sample to its cover check and takes the time lock inside each operation; the counters and the report line `timer-arm retries=<n> deferred=<n>`; `halt_forever(reason)` with twenty distinct reasons. `reconcile_bsp_hardware_arm` kept its signature, so no caller changed.
- *Differences from the design.* The halt record is not written in guest-test builds: the early-record path does not exist there, as for the kernel's other early records. The sites number twenty, not "about twenty-one".
- *Review* (coordinator, against this design, at `7892e55`): nothing sent back. The loop, the cover check and the six tests are as designed. The worker put the revision compare back to see the regression test fail, and it did; the coordinator read the test and did not repeat that.
- *Security review* (coordinator, Claude Mythos 5.2, 2026-11-16, at `7892e55`; Mike's standing instruction that the coordinator reviews). No finding to fix.
  - An arm kept after the revision moved cannot fire later than a deadline: it is kept only when no source holds a deadline earlier than the one it was prepared for. A deadline registered after the check is covered as before, by the registering CPU's request for timer service.
  - The immediate arm is the count-1 shot a past deadline already gets, so it adds no new hardware state.
  - *Residual, Low, by reading:* CPUs that register a still earlier deadline inside each of eight consecutive windows, again and again, keep the BSP in its timer interrupt path. Each round still expires due deadlines and runs their wakes, and it ends when they stop. This replaces a stop of the whole kernel. Scheduled in §9: M8 decides whether consecutive deferrals need a bound.
  - The halt record uses the output path that only tries its lock, at most 64 times, so a held lock cannot keep a CPU from halting; the record can then be missing.
  - No new `unsafe`; the lint ratchet is unchanged (236, 86).
- *Checks* (coordinator, at `7892e55`): `fmt --check`, `xtask clippy`, `xtask kernel-check` and `test -p deepwyrm-kernel --no-fail-fast` exit 0; 1,452 tests passed, none failed.
- *Boots* (coordinator, lane at `7892e55`, Wyrmroot `658a85f`, SDK `56eb579`; all `DEV_BOOT_CHECK_PASS`), with the main leg's counter line:

| Boot | Run under `.tmp/dev-boot/` | Seconds | retries | deferred |
|---|---|---|---|---|
| `--check` | `1794833352292481809` | 95 | 0 | 0 |
| `--check --smp` | `1794833480142677080` | 65 | 0 | 0 |
| `--check --icount` | `1794833567082471914` | 238 | 0 | 0 |
| `--check --icount --smp` | `1794833827293590819` | 221 | 28 | 0 |
| `--check --icount --smp` | `1794834070244491538` | 194 | 17 | 0 |

- *Read these as follows.* The four-CPU icount boot failed three boots of three before the fix and passed two of two after it. The ordinary four-CPU boot lost 7 tries before (the diagnostic build's count) and none after. The 28 and 17 are tries lost to a deadline that really was earlier; no call lost eight in a row. The reboot leg of every boot printed 0 and 0.
- *Instructions per step* (one CPU, `--icount`; thousands; base is main at `1a42ab5`, run `1794832872071629475`, the same kernel code as `c19513d`):

| Step | Base | Fix | Change |
|---|---|---|---|
| map | 908.62 | 904.70 | −0.4% |
| unmap | 2,226.60 | 2,228.00 | +0.1% |
| protect | 3,125.05 | 3,137.48 | +0.4% |
| fill | 4.75 | 4.73 | −0.3% |
| commit | 1,135.75 | 1,136.99 | +0.1% |
| create | 1,209.13 | 1,188.04 | −1.7% |
| teardown | 110.89 | 109.10 | −1.6% |
| finalize | 710.20 | 710.18 | 0.0% |

  Nothing is near the 5% rule; create and teardown move this much between boots of one build (§12.5).
- *Not shown.* That the two halts at `arm_current_normal_quantum` were this fault: they logged nothing, and the only evidence is that the failing boot now passes. Whether the fault could be reached on real hardware. The deferred path and the halt record on a target: no boot took either; they rest on the host tests and on reading. Step instruction counts on four CPUs under icount are not compared with anything yet.
- *Lanes.* `lane/m7-timer-arm` is merged and retired. The diagnostic lanes `lane/m7-diag-base`, `lane/m7-diag-2a` and `lane/m7-diag-halt` still exist with their unmerged throwaway commits; deleting them waits for Mike's word.

### 12.8 Step 2b: what 2a as built changes for it (2026-11-16)

§12.4 is the design and stands. It was written before §12.6's revision of 2a, so the coordinator read it against the code at `18fed40`. These notes add to it; where they differ from §12.4 in a detail, they govern.

1. *The slot accessors.* Every slot read and write in `frame_roles/slot.rs` goes through `self.roles.as_slice()[slot]` or `as_mut_slice()` (27 places), §12.6's narrow readers and the in-place writers `occupy_slot` and `vacate_slot` among them. Those two calls go away. `ChunkedStore` and `GrowableStore` gain `entry(index) -> &T` beside §12.4's `get`, `get_mut` and `set`, so a reader that looks at two fields does not copy 48 bytes. Each accessor finds its slot once. The whole-table scans (`slot_views`, the list checks, the owner scans) walk the chunks with `iter`, not `get` per index.
2. *The start index.* `starts` is `Option<&'static mut [u32]>` today, used in three helpers; it becomes `Option<ChunkedStore<u32>>`.
3. *The test shift.* `growth_plan()` is `growth_plan_with(15)`; `growth_plan_with(min_shift)` computes `shift = max(min_shift, bits(slots - 1) - 6)`. Host tests pass a small minimum (3) so that tables of a few hundred slots are cut into many chunks. Production calls only `growth_plan()`.
4. *The staged runs' slots.* Each staged part is an ordinary allocation and takes one of the 4,096 boot slots, at most 65. A shortage is a staging failure like any other: the staged parts are freed and the boot stops as it does today when growth fails. No code assumes one `RoleTableStorage` record (read: the role appears only in the classification arms and in the one place that writes it).
5. *Where the pointer's contract lives.* `stage_growth_part` is the `unsafe fn`: its caller promises that `base` maps exactly that part's run, writable, 8-aligned and used by nothing else until the part is abandoned or for ever. Adoption relies on what staging was promised and says so in its `SAFETY` comments.
6. *`manager.rs` is split.* It is 1,749 lines. The growth code (the plan, staging, adoption, abandoning, the carving helper) and the start index helpers move to a new `frame_roles/storage.rs`. If `manager.rs` is still above 1,500 lines, `check_invariants` and its helpers move too. Nothing else moves.
7. *The slot-writer test runs on chunks.* §12.6's 6,000-operation differential test of the in-place writers against `store` also runs on a manager grown with the small shift, so occupied and vacated slots cross chunk boundaries.
8. *Measurement.* Base is main at `18fed40` under `--icount` on one CPU (two boots already taken: runs `1794832872071629475` and `1794833567082471914`, which differ only in the timer fix). The coordinator boots 2b the same way. If map, protect or commit is more than 5% above the base, the work stops there and the worker counts instructions per function as in §12.6, before anything is tuned. The four-CPU icount boot is run as well, now that it passes.
9. *The log lines.* `frame-role slots=<n>` gains `shift=<n>` and `groups=<n>`. Nothing in Wyrmroot reads these lines (checked: `dev-boot` does not match them).

### 12.9 Step 2b in chunks fails the stop rule: the counts, and a revised design (2026-11-16; the revision approved by Mike the same day, built and merged: see "As built" at the end)

**Built as designed.** An Opus worker (Claude Opus 5.5) built §12.4 with §12.8's notes in `lane/m7-step2b`: `e081e53` (the code) and `78914b5` (the tests; the worker's `c0a9efc` with one number in its message corrected by the coordinator, same tree). Not merged.

- *Checks (coordinator, at `78914b5`).* `fmt --check`, `xtask clippy`, `xtask kernel-check` and `host test -p deepwyrm-kernel --no-fail-fast` all exit 0: 1,464 tests pass (1,452 on main), ratchet 236 and 86.
- *Boots (coordinator, Wyrmroot `658a85f`, all `DEV_BOOT_CHECK_PASS`).* `--check` (`.tmp/dev-boot/1794836509102625794`), `--check --smp` (`…6632096712907`), `--check --icount` (`…6229407366838`), `--check --icount --smp` (`…6735837218226`, timer-arm retries 15, deferred 0). The table logs `frame-role slots=506628 shift=15 groups=16`.
- *Review (coordinator, Claude Mythos 5.2, of `1a4dd09..78914b5`).* No defect found. The code does what §12.4 says: every check before any change in adoption, a refused part or plan changes nothing, the pointer contract sits in the one `unsafe fn`, and the tests are behaviour tests, each shown by the worker to fail against a fault.

**The cost (coordinator, one CPU under `--icount`, thousands of guest instructions per step).** Base is main: runs `…3567082471914` and `…2872071629475`, which agree within 0.4% on the first five rows.

| Call | Main | 2b in chunks | Difference |
|---|---|---|---|
| map | 904.70 | 1,075.03 | +18.8% |
| unmap | 2,228.00 | 2,643.32 | +18.6% |
| protect | 3,137.48 | 3,631.56 | +15.7% |
| commit | 1,136.99 | 1,321.25 | +16.2% |
| finalize | 710.18 | 1,005.26 | +41.5% |
| eager create | 1,188.04 | 1,239.70 | +4.3% |
| fill-in, teardown, release | | | within 2% |

The stop rule is 5%. The work stopped there, and the worker counted before anything was tuned (§12.8 note 8).

**Counted** (the worker, throwaway lanes `lane/m7-count-base` at `5740baa` and `lane/m7-count-2b` at `f4fa14a`, never merged; five one-CPU icount boots, `…7217257824925`, `…7584556030208`, `…7974678091775`, `…8296561786621`, `…8578889352454`; its full tables are kept in `.tmp/coord/2b-count-fine.md` and `2b-count-coarse.md`).

- *How many lookups a step makes in the chunked arrays* (plain counters, 2b): map 6,832, unmap 18,512, protect 23,556, commit 7,446, finalize 16,653. Slot reads are most of map, unmap and protect (two per slot looked at, one through `entry_checked` and one through `entry`); buddy tag reads are most of finalize (7,760 a step, about 16 per page freed).
- *What each lookup costs.* The step's extra divided by its lookups: 17.7 to 24.9 more instructions per lookup.
- *The lookup as compiled* (`llvm-objdump` of the two unprobed kernels). A slot read up to the load of its page count: 11 instructions on main, 21 in chunks (the shift is loaded and the mask rebuilt on every lookup, two bounds checks, two pointer loads). A tag read in the free path: 4 on main, 15 in chunks, four of them reloads from the stack.
- *The rest is how the callers are now built.* On main `validate_table_identity` has `table_facts`, `slot`, `live_generation` and `table_at` inlined, and its two reads of one slot share one bounds check and one address. In chunks `table_facts` is an out-of-line call returning through the stack that does two complete chunk lookups of the same slot. Per call: `validate_table_identity` 59 and 119, `is_on_demand` 34 and about 88, `table_identity` about 155 and 214. Why the compiler stopped inlining and merging there is the worker's inference (the larger accessors crossed its limits), not counted.
- *It reconciles.* With probes on the 18 public entry points only (inlining as in the unprobed kernel), the probed functions hold 98% of the extra on map, unmap, protect and finalize. On commit they hold 126%: not reconciled; the number of commit steps differs by up to 5% between those boots.
- *Calls per step are the same in both kernels.* Chunks call nothing more often; each lookup costs more.

**What the counts rule out.** At the 5% rule a step may spend this many more instructions per lookup: map 6.6, unmap 6.0, protect 6.7, commit 7.6, finalize 2.1. The chunk lookup alone, as compiled, adds 10 or 11. A tighter accessor (a constant shift, a directory held inline) would have to come in under those numbers after inlining, on every hot caller, and finalize leaves room for two instructions per tag read. That has not been built or measured, so it is not ruled out by a count; it is set aside because the next design needs no accessor at all.

**Revised design: the table in pieces of RAM, at one virtual range.** §12.4 decision 1 set this aside for its cost in page tables and proofs. The counts change that choice: with it the slot, start-index, tag and link arrays are plain slices again, and `slot.rs`, `buddy.rs` and the start-index helpers stay exactly the code on main, which is the code the base runs measured. The table's RAM is still taken in pieces, so §9's R1 is still closed. The work starts from main, not from the chunked lane; `ChunkedStore` is not taken. From that lane come the split of `manager.rs`, the staging of runs and its tests, reworked as below.

1. *The table map* (new `arch/x86_64/mm/table_map.rs`, host-compiled like `direct_map.rs`). A kernel range at `TABLE_MAP_BASE = 0xffff_c000_0000_0000` (PML4 slot 384, the first slot after the direct map's 128; the scratch window is slot 510 and the kernel image 511; the worker confirms 384 and 385 are unused), two PML4 slots long: 1 TiB, which holds the table of the 64 TiB the direct map can span (1.49% of it). `TableMap` records the pieces in order, each a physical start and a length in whole pages, at most `DIRECT_MAP_RANGE_CAPACITY` of them; piece `k` is mapped at the base plus the lengths of the pieces before it. Its leaves are read-write, no-execute and supervisor-only, the direct map's flags. Each leaf is the largest of 1 GiB (when the CPU has them), 2 MiB and 4 KiB for which the virtual address and the physical address are both aligned and the leaf ends inside its piece. `translate(virtual page)` gives the physical page and the bytes left in its piece. One `TABLE_MAP`, filled once while the deep root is built and read-only from then on.
2. *The pieces are taken while the root is built, before activation.* The layout needs only the allocator's initial frames, which are fixed at boot, and the runs need not be touched before activation. After `build_direct_map`, `build_table_map` asks the manager for `grown_layout()` (as on main: one layout, offsets from one base) and takes its pages in two passes. First, pieces aligned to 2 MiB whose lengths are multiples of 2 MiB, each the largest the allocator has (at most what is left), until less than 2 MiB is left or no aligned free run remains. Then the rest in pieces of any page alignment, largest first. On an ordinary map this is one large piece and a tail under 2 MiB. Each run is staged with the manager (item 4), then the map is filled from the staged runs and every leaf is written with `ensure_table`, as `build_direct_map` writes its own. A failure anywhere is a failed root build, which stops the boot as every other build failure does; so there is no abandoning of staged runs, and the chunked lane's `abandon_growth` is not taken.
3. *The allocator, boot phase only.* `allocate_largest_aligned(max_pages, align_pages)` on `PhysicalFrameAllocator` and the manager: among the free ranges, the one whose interior aligned to `align_pages` is longest; it takes `min(max_pages, that interior rounded down to a multiple of align_pages)` from the first aligned page, or reports that nothing fits. It may split a free range in two; the free list's bound holds (within one initial range the free ranges are at most its live runs plus one, wherever a run lies; the worker checks this against `free_range_bound`'s proof in `memory/physical.rs` and stops if it does not hold). Refused once the buddy allocator has taken over.
4. *The manager* (`frame_roles/storage.rs`, new, taking the growth code and the start-index helpers out of `manager.rs`, which falls under 1,500 lines).
   - `stage_growth_part(grant)` records a run as the next piece. Safe: it takes no pointer. It refuses, returning the grant and changing nothing, a full staging array (`MAX_GROWTH_PARTS`, equal to the table map's capacity), a grant that is not a live uninitialised allocation, and any part once the table is grown.
   - `staged_growth_parts()` yields each staged run's start and length, in order.
   - `unsafe fn adopt_storage(base)`. Its caller promises that `base` maps the staged runs back to back in staging order, writable, 8-aligned, used by nothing else, for the rest of the kernel's life. Every check comes before any change: not grown, the staged runs' pages equal to the layout's, every staged grant still valid, the base aligned, the buddy storage acceptable. Then it does what main's adoption does from one base, and every staged run takes the `RoleTableStorage` role.
   - `check_invariants` gains: the staged parts are a prefix of the array; before growth each is still its uninitialised allocation and no run holds the table's role; after it the runs holding the table's role are exactly the staged parts.
   - `GrowableStore`, the start index and `BuddyStorage` keep main's types. `growable.rs`'s module comment is corrected (§9).
5. *The graph check* (`activation/graph.rs`). `validate_table_map_entry`, beside `validate_direct_entry`: a leaf in the table map's slots must have exactly the leaf flags for its size (1 GiB only when the CPU has them), map exactly `translate` of its address, and end inside its piece; a table there must cover some mapped address. The walk takes that branch for addresses in the table map's slots when a table map is bound; with none bound, an entry there fails as an extra leaf does today. After the walk the leaves' bytes must equal the map's (a new `TableMapCoverage` error). Before it: no kernel segment and no scratch page may lie in the table map's slots, and the map's pieces must be exactly the manager's staged runs, in order. The scratch bindings carry the map as they carry the direct map.
6. *Adoption* (`grow_frame_roles`, after activation as now). It calls `adopt_storage(TABLE_MAP_BASE)`. Its `SAFETY` comment rests on item 5: the active root passed the check that the table map's leaves cover the staged runs exactly and in order. Other roots copy the kernel half's 256 PML4 entries from the primordial root (`KernelHalfBinding`), so they have the map without further work. No TLB entry needs flushing: the mapping exists before the root is ever loaded. The table's frames also lie in the direct map, as every allocator frame does and as the whole table does on main; nothing hands out a direct-map address for a run holding the table's role.
7. *The log line.* `frame-role slots=<n> pieces=<n>`.

**Tests (host, behaviour).**

- `table_map.rs`: over generated piece lists, the leaves cover every piece exactly once, each aligned in both spaces, inside its piece and the largest that fits; `translate` agrees with them; `push` refuses an empty or unaligned piece, one overlapping an earlier piece, one past the capacity and one past the span.
- Graph: every leaf the map emits is accepted; refused are a user or executable leaf, a wrong frame, a leaf running past its piece, a 1 GiB leaf without the CPU feature, a table over nothing mapped, a present entry in slot 384 with no map bound, leaves short of the map, and pieces that are not the manager's staged runs. These run in the model the direct map's graph tests use.
- Allocator: the aligned allocation starts aligned, is a multiple of the alignment, is never more than asked, conserves free pages, keeps the invariants on generated maps, and is refused after growth.
- Manager: growth from several staged runs laid back to back in one host buffer keeps identities, indexes every start and gives every run the table's role; main's grown-phase tests and §12.6's 6,000-operation writer test pass on it unchanged; each staging and adoption refusal changes nothing; growth succeeds on a map whose largest free range is smaller than the table.
- Each new check is shown to fail against a real fault, at least: a leaf mapped at the wrong offset of its piece, adoption accepting fewer staged pages than the layout, a staged run left without the table's role, an aligned allocation that starts unaligned.
- `build_table_map` and `grow_frame_roles` are target-only and have no host test. Every boot runs the graph check over the map they build, and the dev-boot guest's table should come out as two pieces (the tail), which the log line shows; if so the join between pieces is used on every boot.

**Checks and measurement.** The four commands and the four boots, as for the chunked build. The stop rule is 5% on map, unmap, protect, commit and finalize against main's runs above. The hot paths are main's source unchanged; whether the counts come out the same is measured, not assumed. If a row is over, the work stops and the cause is counted first.

**Review.** The coordinator reviews the diff and does the security review: this adds a kernel mapping, a region to the activation proof and an `unsafe` contract at adoption.

**Not shown by this design, and where it goes.** On main the table is reached through the direct map, in 1 GiB pages where the CPU has them; here it is reached in 2 MiB pages unless a piece happens to be aligned for 1 GiB. Instruction counts cannot show what that costs a real TLB. It is in §9 for M8, with the other items that need a time on hardware. A map with almost no free run aligned to 2 MiB falls to 4 KiB leaves and can run out of table frames (2,048) or boot slots; the boot then stops with a capacity error, as it stops on main today on any map without one run for the whole table.

**Lanes kept at the time of the design** (all unmerged): `lane/m7-step2b` at `78914b5` (the chunked build; its staging code and tests were the starting material for item 4), `lane/m7-count-base` at `5740baa` and `lane/m7-count-2b` at `f4fa14a` (the counts), and the three diagnostic lanes of §12.6 and §12.7. "As built" below says where they stand.

**As built (2026-11-16).** Mike approved the revision the same day ("Approve 12.9"). Deepwyrm `9d62d5c` merges `lane/m7-table-map`: `61fdfbc` (the aligned boot-phase allocation, item 3), `9944ead` (the table map, item 1), `6fd9700` (items 2 and 4 to 7 and their tests) and `843fd24` (one more graph test), by an Opus worker (Claude Opus 5.5) from the coordinator's design. All five commits are unsigned (the key is locked) and are re-signed before any push. `abi/` and `crates/` are untouched; Wyrmroot stays at `658a85f`.

- *Built as designed*, with these differences. The graph check also requires the frame a large leaf maps to be aligned to the leaf's size; without that a 2 MiB leaf over unaligned RAM passed the "maps exactly `translate`" check (the worker's test shows it). `TableMapCoverage` reports both leaves short of the map and pieces that are not the staged runs. `grow_frame_roles` compares the map's pieces with the staged runs again before adopting. `adopt_storage` returns a plain error and leaves the staged runs where they are (a refusal stops the boot). The three start-index helpers moved to `storage.rs` with their bodies unchanged and gained `pub(super)`. `frame_roles/slot_tests.rs` was touched, to call the new test helper. `manager.rs` is 1,504 lines (1,749 before).
- *What the design asked to be verified* (the worker, by reading). PML4 slots 384 and 385 were unused: the direct map is 256 to 383, the scratch window is fixed at slot 510 by the handoff contract and the image links in slot 511; a compile-time assertion now holds the table map between them. An allocation from the middle of a free range keeps the free list within `free_range_bound`, whose proof text now says so; the code refuses the split, before any change, when the list is full. A failed root build and a failed growth both panic in `lib.rs`; no caller survives either.
- *Review and security review* (coordinator, Claude Mythos 5.2, 2026-11-16, of `6459f76..843fd24`; the author was the worker). No defect found. Read: `table_map.rs`, `storage.rs`, and the whole diff of `build.rs`, `graph.rs`, `activation.rs`, `physical.rs`, `frame_roles.rs` and `manager.rs`. Checked:
  - `slot.rs` and `buddy.rs` have no diff against main, and `GrowableStore`, the start index and `BuddyStorage` keep their types, so the hot paths are main's.
  - Adoption makes every check before any change: not grown, the staged runs' pages exactly the layout's, every staged grant still its live allocation, the base aligned, the buddy storage acceptable. From there it is main's adoption, with every staged run given the table's role.
  - The `unsafe` contract at adoption rests on the graph check, which the root passes before it is ever loaded: each leaf in slots 384 and 385 has exactly the direct map's flags for its size (so supervisor-only, writable, never executable), maps exactly the frame the map gives for its address, is aligned for its size and ends inside its piece; the leaves' bytes equal the map's; the pieces are the manager's staged runs in order; no kernel segment or scratch page lies in those slots; and with no map bound any entry there fails. Tables there are checked as owned tables of the primordial owner, as the direct map's are.
  - Other roots copy all 256 kernel PML4 entries from the primordial root, so they hold the same map; nothing changes it after activation, so no TLB entry is ever stale.
  - The piece loop ends: every allocation takes at least one page and the staging array is bounded. Sizes and addresses use checked arithmetic, and the map refuses a piece that overflows, overlaps an earlier piece or passes 1 TiB in total.
  - Risks kept, all Low. The table's frames also lie in the direct map, as on main; no API hands out a direct-map address for a run holding the table's role. `activation/tests.rs` is 3,792 lines; it was 3,408 before this change, already past the 1,500-line guide (not split here). Commits `61fdfbc` and `9944ead` were not checked on their own; only the lane's tip was.
- *Tests (host).* 1,477 kernel tests pass (1,452 before). New: the aligned allocation on generated maps; the table map's leaves and `translate` on generated pieces and `push`'s refusals; eleven graph tests (the builder's shape accepted with and without 1 GiB pages, and each refusal of item 5, the segment and scratch-page layout check included); growth from seven staged runs, the staging and adoption refusals, growth on a map whose largest free range is smaller than the table, and the storage invariant. Main's grown-phase tests and §12.6's writer test now grow from three staged runs and assert what they asserted. The worker showed the new checks failing against fourteen injected faults, the four this design named among them.
- *Checks (coordinator).* At `6fd9700`: `fmt --check`, `xtask clippy` (ratchet 236 and 86), `xtask kernel-check` and `host test -p deepwyrm-kernel --no-fail-fast` (1,476 passed) all exit 0. At `843fd24`, which adds one test: fmt, clippy and the tests again, 1,477 passed. The merge's tree is `843fd24`'s.
- *Boots (coordinator, development tier, Wyrmroot `658a85f`, at `6fd9700`, all `DEV_BOOT_CHECK_PASS`).* `--check` (`.tmp/dev-boot/1794847774365771863`), `--check --smp` (`…7894240623178`), `--check --icount` (`…7514915420574`) and `--check --icount --smp` (`…7985571220484`; timer-arm retries 18, deferred 0). Each logs `frame-role slots=506623 pieces=2` (506,599 on four CPUs): one aligned piece and the tail, so the join between pieces is used on every boot. Free pages after growth: 494,929, against 494,941 on main.
- *Instruction counts* (one CPU under `--icount`, thousands of guest instructions per step; main is run `…3567082471914`, with main's second boot `…2872071629475` beside it):

| Call | Main | Main, second boot | Table map | Difference from main |
|---|---|---|---|---|
| map | 904.70 | 908.62 | 902.48 | −0.2% |
| unmap | 2,228.00 | 2,226.60 | 2,228.33 | 0.0% |
| protect | 3,137.48 | 3,125.05 | 3,138.38 | 0.0% |
| commit | 1,136.99 | 1,135.75 | 1,139.54 | +0.2% |
| finalize | 710.18 | 710.20 | 714.10 | +0.6% |
| eager create | 1,188.04 | 1,209.13 | 1,219.43 | +2.6% |
| fill-in | 4.73 | 4.75 | 4.69 | −0.9% |
| teardown | 109.10 | 110.89 | 110.82 | +1.6% |

- *Read with §12.5's limits.* Nothing passes the 5% rule. Eager create and teardown move 1.6 to 1.8% between two boots of main, so their rows show no settled cost. These are instruction counts on one CPU, not times.
- *Not shown.* Hardware time, and with it the TLB cost of reaching the table in 2 MiB pages (§9, M8). A boot whose table has more than two pieces, or 4 KiB leaves beyond the tail: host tests cover the map, the check and the manager on such shapes, but `build_table_map` and `grow_frame_roles` are target-only and ran only on the dev-boot guest's map. A machine with 1 GiB of table or more.
- *Lanes.* `lane/m7-table-map` is merged and retired. The six throwaway lanes were deleted the same day on Mike's word, each checked clean and at its recorded commit first: `lane/m7-step2b` (`78914b5`), `lane/m7-count-base` (`5740baa`), `lane/m7-count-2b` (`f4fa14a`), `lane/m7-diag-base` (`6ab6259`), `lane/m7-diag-2a` (`54ed5b8`) and `lane/m7-diag-halt` (`f8b7c31`). Their commits are no longer on any branch; what they found is in §12.6, §12.7 and this section. No lane remains.

### 12.10 Step 3: an index for fragmented eager backings: design (2026-11-16; approved by Mike the same day; both parts built and merged: see "Part 1 as built" and "Part 2 as built" at the end)

Read for this design: Deepwyrm `0696682` (`memory/frame_roles/chain.rs` and `index.rs` in full; `frame_roles.rs`'s grant, allocation and cursor types; `memory/object.rs`'s finalization and owed queue; `arch/x86_64/mm/journal/publisher.rs`'s batch validation and page descriptor; the callers of every chain and index entry point), §6.2 to §6.8, §7.3, §8.3, §8.4 and §10.12 of this plan, and, through a read-only survey subagent, Wyrmroot `658a85f` (`userspace/hello/src/stream_main.rs`, `tools/xtask/src/dev_boot/memory.rs`, `userspace/system-init/src/job_memory.rs` and `jobs.rs`) and Deepwyrm's pool sizes (`kernel/arch/x86_64/pools.toml`).

**What the code does today, by reading.** An eager backing is a chain of runs, and the buddy allocator gives each `allocate_backing` the largest free block first (`take_run`), so a backing has many runs only when memory is fragmented. For a backing of N runs:

- Every map, unmap and protect step checks its mappings with `validate_object_range`, which for a chain calls `object_segments`, which calls `chain_totals`: a walk of all N runs, per mapping, per step.
- Every step starts its page lookups with a cursor at the chain's head (`BackingCursor::for_backing`), so the step's first lookup walks every run before its offset: up to N.
- A creation's zeroing step (`zero_backing_pages`) calls `chain_totals` and then walks from the head to its first page.
- So a call over the whole object in S steps reads about S × N runs where an unfragmented one reads S. This is §9's R2.
- Two holds are not steps at all: `allocate_backing` takes all N runs in one hold, and finalization frees all N in one hold (`cancel_object_backing` → `release_chain`), where an on-demand backing is freed in owed steps (§10.12).

None of this has been measured: no check boot has ever had a fragmented eager object, and every "as built" in this plan says so. How much a step costs at a given N is therefore not known, and part 1 finds out before part 2 is built.

**Part 1: a fragmented guest (Wyrmroot), built first.**

Why it takes a recipe: an eager object lands in fragments only once every larger free block is gone, a job's budget is capped at 512 MiB in the dev-boot config, the jobs together are limited to free memory less a 256 MiB reserve, a region has 64 mapping slots and a job 64 memory objects. So fragments are made without mappings, and other jobs hold the large blocks.

1. *Fragment.* A new `bin/hello fragmented` mode creates two on-demand objects, P (pins) and H (holes), and commits their pages alternately with `memory_object_commit`: one page of P, then seven of H, about 16,000 times. Single-page allocations from the buddy allocator come out ascending and adjacent (`Buddy::take` returns a block's lowest pages), so the frames interleave: one pinned, seven hole. P ends at about 64 MiB and H at about 448 MiB, together the job's 512 MiB. If a commit needs a mapping, each object is mapped once; the worker confirms which.
2. *Free the holes.* It closes H. Finalization frees H's pages in owed steps; the mode waits until its usage has fallen. Each hole of seven pages is now free blocks of 1, 2 and 4 pages that cannot merge past the pinned page.
3. *Soak the large blocks.* Before step 1 the check starts other jobs in the existing `hold` mode, sized from the free count the check already reads, so that the free memory outside the holes is about 96 MiB less than the object of step 4. The window for that size is about 190 MiB wide (from the budget cap, the reserve and P), so it need not be exact.
4. *Measure.* The mode creates one eager object C of about 448 MiB, which takes the remaining large blocks and then about 96 MiB of holes, in runs of at most four pages: on the order of ten thousand runs. It maps it, touches every page (checking each reads zero), protects it read-only, reads back, unmaps and closes it, and prints one line with the time of each call and the object's run count. The run count comes from the kernel's step report or a new field of an existing status reply; the worker proposes which, and a new field is an ABI question that comes back to the coordinator before it is built.
5. *In the check.* `dev-boot --check` runs it after the existing eager probe, requires `fragmented ok` and that usage returns to the base afterwards, and echoes the timing line. Under `--icount` those times are guest instructions. It is also the first guest run of a fragmented eager object at all.
6. *Measured on main first.* The coordinator boots main with the probe, one CPU under `--icount`, twice. If the fragmented object's map, protect, unmap and zeroing cost no more than 10% above the same calls on the unfragmented 256 MiB object, per page, part 2 is not built as designed and this section is revised with the numbers. Otherwise the numbers are the base for part 2.

Not known until it is built: how long the probe adds to a check boot (about 32,000 commit calls, the soak jobs' zeroing, and on main the cost being measured). If it adds more than about a minute to the plain check, the sizes are cut or it runs only under `--icount`, and the coordinator says which.

**Part 2: the indexed backing (Deepwyrm).** A backing whose allocation took more than 16 runs (`INDEX_RUN_THRESHOLD`, §6.8's figure) is held as an index, not a chain: M6's 512-way radix tree keyed by object page (§8.3), with leaves that name runs. A backing of 16 runs or fewer stays a chain and runs today's code unchanged. On the dev-boot guest the largest free block is 512 MiB, so every backing the check makes today is one run or a few.

1. *Shape.* The backing's identity is its index root, as an on-demand backing's is. `IndexRootLink` gains a state: `OnDemand`, `EagerAllocated` (runs taken, not yet zeroed) or `Eager`. Every object page's leaf entry holds the raw identity of the run containing that page, so a run of n pages is named by n entries. A run under an eager root holds the `ObjectPage` role with its first object page as its place and any length; under an on-demand root an `ObjectPage` is still exactly one page. No role variant is added, so the stored-role matches in `slot.rs` keep their arms; only the packing of the root's link changes there.
2. *Lookup.* `resolve_at` already sends an index root to `index_resolve`. The entry check becomes: the entry's owner is this root, and either the root is on demand and the entry is one page at exactly this place (today's rule), or the root is `Eager` and the run's place is at or below the page and the page lies inside the run. The physical address is the run's start plus the page's offset in it. A lookup reads at most four nodes whatever N is. An `EagerAllocated` root resolves for nobody but the zeroing below.
3. *Validation.* `validate_object_range` on an index root is the bounds check against the root's page count that on-demand backings already use: no walk.
4. *Creation.* `allocate_backing` builds the chain as now. If it took more than 16 runs and the manager has its index memory, it converts in the same hold, in two passes. First it takes and zeroes the root and every node the object's size needs and links them, which is the only part that can fail; on failure the nodes and the still-whole chain are freed and the allocation fails as it does today. Then, with nothing left that can fail, it walks the chain once, writes each run's entries and gives each run its `ObjectPage` role. With no index memory (before growth) the backing stays a chain. `BackingAllocation` and `ObjectBackingGrant` carry the root's identity, and the grant's kind is a new `ObjectBackingKind::AllocatorIndexed`.
5. *Zeroing.* `zero_backing_pages` on an indexed allocation resolves its first page through the index and goes run by run: the pages of its range plus the runs it crosses. `assume_backing_zeroed` changes the root's state from `EagerAllocated` to `Eager`, one write where a chain re-roles every run.
6. *Freeing in steps.* `defer_finalization` also queues a page-backed object whose backing is indexed, and `release_index_step` frees an eager root's runs as it frees pages: at the cursor's entry it frees the whole run, counts its pages as freed and moves the cursor to the run's end, and frees each node when the cursor passes its end, as now. `cancel_backing_allocation` (a failed creation) and the final `cancel_object_backing` free through `release_index`.
7. *What must refuse an eager root.* `is_on_demand`, `commit_on_demand_page`, both commit-cost functions, `decommit_on_demand_range` and `on_demand_frames` take an on-demand root only; an eager root is `WrongRole` to them (and `false` to `is_on_demand`), so the fault path, release on unmap and commit never treat an eager object as on demand. `FrameRole::kind` reports the root by its state.
8. *Charging (a default, Mike may change it).* An eager object is charged its pages at creation, before allocation, as now. The index's nodes, at most one page per 2 MiB of object plus three, are not charged: they are not known until the allocation has found more than 16 runs. The owed step lowers the object's charge by the run pages it frees, not by nodes.
9. *Invariants.* `check_indexes` gains: under an `Eager` or `EagerAllocated` root every page below the root's count has an entry, each run is reached at its first page and counted once, the runs' pages sum to the root's count, and each entry inside a run names that run. Under an on-demand root an `ObjectPage` is one page, as now.

**Left as it is, and where it goes.** `allocate_backing` still takes all N runs in one hold, and the conversion adds one entry write per page to that hold. That is step 3b: allocation in steps, which changes the creation call's phases; it is designed after part 1 has measured how long that hold is on a fragmented guest. A walk over an indexed backing pays a full index lookup per page, where a chain's cursor pays one step; part 1's probe measures it, and a cursor that remembers its leaf is the lever if a step is slow.

**Tests (host, behaviour).**

- An indexed backing made on a fragmented model allocator: every page resolves to the frame its chain would have given (compared with the chain of the same allocation before conversion); a lookup reads at most four nodes, counted through the test's `IndexMemory`, for 17 runs and for thousands; pages past the end and a stale or foreign root are refused.
- Conversion: 16 runs stay a chain and 17 become an index; a node allocation failing at each position frees everything and leaves the allocator and the invariants as before; with no index memory the backing stays a chain.
- Zeroing by ranges that start and end inside runs zeroes each page once; the state change makes the backing resolvable and not before.
- Finalization in steps frees every run and node across step boundaries that fall inside a run and inside a leaf, with the pages freed summing to the object's.
- Every on-demand entry point refuses an eager root, and an on-demand root still refuses a multi-page entry.
- M3's chain tests, M6's index tests and the object tests pass unchanged in what they assert.
- Each new check is shown to fail against a real fault, at least: a lookup that ignores the page's offset in its run, a conversion that leaves one run on the chain, a step that frees a run twice, an on-demand entry point that accepts an eager root.

**Checks and measurement.** The four commands and the four boots. Unfragmented, against main: the 5% stop rule on every row of §12.9's table, on-demand rows included, since `index.rs` and the root's packing change. Fragmented, against part 1's numbers for main: the probe's map, protect, unmap, zeroing and close. What part 2 must show is that those no longer grow with the run count; the figure it is held to is set when part 1's numbers exist.

**Review.** The coordinator reviews both parts and does the security review of part 2: it changes which frames a mapping, a DMA mapping and a boot write can reach, and how an object's memory is freed.

**Decisions this asks of Mike.** Approve the two parts in this order (the probe, measure, then the index). The defaults taken: the threshold of 16 runs, uncharged index nodes, and the probe as part of every `dev-boot --check`.

**Part 1 as built and measured (2026-11-16).** Mike approved the design ("Approve and build part 1"). Deepwyrm `269843f` merges `b1e7ca2` (the step report's `backing-runs longest=<runs> pages=<pages>` line: the eager backing with the most runs since boot) and Wyrmroot `3ffdee3` merges `fa8fc1a`, `21ae618`, `a3099dc` and `60fbdfe` (the probe), all by Opus workers (Claude Opus 5.5) from the coordinator's briefs. Every commit is unsigned (the key is locked) and is re-signed before any push. No ABI changed; Wyrmroot's check now needs a Deepwyrm at `269843f` or later, which `dev-boot` builds from the local checkout.

- *How the probe differs from the recipe above, and why.* A shell runs at most three jobs at once (`MAX_JOBS_PER_SHELL`, `run` jobs included), not four, so soak jobs could not hold the large blocks. Two jobs fragment instead, one after the other, and the probe runs after the CPU hogs end, when all three slots are free. Each `fragment` job commits one pinned page then three hole pages up to its budget, closes the holes, and then takes an eager object that brings it to its budget, which is the sign the harness waits for. The second job first commits a 382 MiB filler that takes the first job's holes, so its own pins land in large blocks, and gives the filler back with its holes. The measuring job takes a 60 MiB eager top-up and then the 448 MiB object. Holes total 475.5 MiB; about 79 MiB of the measured object comes from them.
- *The baseline is the same object in the same place.* The first build timed the unfragmented object inside the eager probe, while the hogs ran; the probe's clock keeps running while a hog has the CPU, and that line came out slower than the fragmented one. `hello unfragmented` now runs the same code as `hello fragmented` right before the first fragmenter, with the hogs ended and usage back at the base.
- *What the check requires.* `unfragmented ok` and `fragmented ok` with a normal exit and the planned budget, usage back to the base afterwards, and after the boot a `backing-runs longest` of at least 1,000. It echoes both timing lines and the sizes it computed.
- *Review (coordinator, Claude Mythos 5.2).* Read: both diffs whole. No defect found. The kernel change is one relaxed atomic and a report line; the probe is guest and harness code and loosens no existing check. `hello eager` keeps its three sizes and gains `close-us=`.
- *Checks (coordinator).* Deepwyrm at `b1e7ca2`: `fmt --check`, `xtask clippy` (ratchet 236 and 86), `xtask kernel-check` and 1,478 kernel tests pass; one check boot passes (`.tmp/dev-boot/1794850961897613165`) and logs `backing-runs longest=1 pages=13`, so no eager object in the check before the probe had more than one run. Wyrmroot at `60fbdfe`: `xtask test fmt`, `clippy` and `unit` pass. Boots with both, all `DEV_BOOT_CHECK_PASS`: `--check --icount` twice (`…3685325317555`, `…3983611981301`), `--check` (`…4275357835265`, 107 s against 97 s before the probe, one sample each) and `--check --smp` (`…4404778267192`).
- *The measurement* (main, one CPU under `--icount`; thousands of guest instructions for the whole call on one 448 MiB eager object; the fragmented object has 10,171 runs of at most two pages over its last 79 MiB):

| Call | Unfragmented, boot 1 | Fragmented, boot 1 | Fragmented, boot 2 | Change (boot 1) |
|---|---|---|---|---|
| create | 81,716 | 118,456 | 165,486 | +45% |
| map | 814,140 | 1,295,288 | 1,249,692 | +59% |
| protect | 765,132 | 1,709,942 | 1,709,943 | +123% |
| unmap | 721,024 | 1,241,618 | 1,241,619 | +72% |
| close | 138 | 9,508 | 9,508 | 69 times |
| touch every page | 716 | 722 | 722 | +1% |

- *Read.* The unfragmented column and the worker's own boot agree with boot 1 within 0.02% on every row. Protect, unmap and close repeat exactly between boots; the fragmented create and map do not (create 118,456 and 165,486, map 1,295,288 and 1,249,692), and why is not known. The gate of part 1 item 6 was 10%: it is passed several times over, so part 2 is built. A map is 224 steps of 2 MiB, so a fragmented step pays about 2.1 million more instructions on map, 2.3 on unmap and 4.2 on protect, which is 210 to 415 per run of the backing per step. The close frees all 10,171 runs in one hold of 9.5 million instructions, about 930 a run. These are instruction counts on one CPU, not times, and one fragmentation level: that the cost grows with the run count is from reading the code, not from a second measurement.
- *The step report's means have a new base.* The probe's calls are in the whole-boot means: against the boots before it, map is 76% up, protect 57%, unmap 35%, create 37%, and commit 95% down (about 81,000 one-page commit steps). Boots before and after the probe do not compare. Part 2's unfragmented check compares the probe's `unfragmented` line and the on-demand rows of probe-carrying boots of main (`…3685325317555`, `…3983611981301`) with the same from its lane.
- *The figures part 2 is held to* (set now, as the design said): on the fragmented object, map, protect and unmap within 15% of the unfragmented object in the same boot; create no higher than main's fragmented create (118,456, the lower of the two boots); the close call itself within 15% of the unfragmented close plus what queueing costs, with the freeing in owed steps none longer than the longest finalize step main shows; and the unfragmented line within 5% of main's. If one is missed the work stops and the cause is counted before anything is tuned.
- *Not shown.* Hardware. A second run count. Whether an index node or another kernel page lands among the pins (it would act as one more pin). The check's times on a loaded host: the 10 seconds the probe adds is from single boots.
- *Lanes.* `lane/m7-run-count` (Deepwyrm) and `lane/m7-frag-probe` (Wyrmroot) are merged and retired; no lane remains.

**Part 2 as built and measured (2026-11-16).** Deepwyrm `9114920` merges `lane/m7-index` (`baf6402`, `016bb0e`, `badf93b`, then the review round `c339b92`, `f9a186b`, `d7eae39`), built by an Opus worker (Claude Opus 5.5) from the coordinator's brief. Every commit is unsigned (the key is locked) and is re-signed before any push. No ABI changed and Wyrmroot is unchanged.

- *What it is.* `allocate_backing` converts a backing of more than 16 runs (`INDEX_RUN_THRESHOLD`) to an index: the root and every node are taken, zeroed and linked first, the only part that can fail, and then one walk of the chain writes each run's entries and gives the run the `ObjectPage` role with its first object page as its place. The root carries a state: `OnDemand`, `EagerAllocated` (runs taken, not zeroed: it resolves for its zeroing only), `Eager`, and `EagerFreeing`. The backing's kind is `ObjectBackingKind::AllocatorIndexed`. A lookup under an eager root takes the run whose place is at or below the page and holds it; under an on-demand root a page is still exactly one page at exactly its place. The object's finalization is queued and done in owed steps, which lower its charge by the run pages freed; index nodes are not charged. Every on-demand entry point refuses an eager root.
- *Where it differs from the design above, and why.*
  1. A stepped release frees a run at its last leaf, not at the cursor's first entry: a run that goes past the cursor's leaf moves the cursor to the leaf's end, and the leaf is freed; a run that ends with a leaf is freed whole; a run that ends inside a leaf has its entries cleared, one visit each, and is then freed. Freeing at the first entry would leave later leaves naming a freed slot. A host test pins the visits: one per leaf passed, one per node freed, one per entry cleared.
  2. The fourth state, `EagerFreeing`, is the coordinator's addition after review. The first release step writes it to the root. From then on no lookup resolves the backing, and the invariant check can tell a half-freed index (entries may start past page 0) from a live one, which must be whole from page 0. As first built the check accepted a live eager index missing its first pages.
  3. Node creation is a loop, level by level, since `kernel-check` refuses new recursion a syscall reaches.
  4. With no index memory set, or more than 2^36 pages, a backing stays a chain. If the nodes cannot be taken the allocation fails and frees all it took; it does not fall back to a chain. `grown_tests::running_out_of_memory_mid_backing_frees_every_run_taken`, which takes every free page in one-page runs, now asserts that failure and keeps its old assertions with index memory unset.
- *Review, security review included (coordinator, Claude Mythos 5.2).* Read: both rounds' diffs whole, and every caller of `resolve_at`, `validate_object_range`, `object_segments`, `cancel_object_backing`, `defer_finalization` and of a grant's kind or first-run address. No defect found that reaches wrong memory. Every mapping, DMA mapping and boot write reaches an indexed backing's frames only through `index_walk`, which checks each entry's owner against the root, its role, and that the page lies inside the run; a stale or foreign entry fails as before. An unzeroed backing (`EagerAllocated`) and one being freed (`EagerFreeing`) resolve for nobody. No production code uses an object backing's first-run address, which for an index is its root node. Sent back and fixed: the weakened invariant check (item 2 above), a test name and a comment. Scheduled in §9: the whole-backing cancel in one hold, and `manager.rs` at 1,507 lines.
- *Tests.* 1,495 kernel tests (1,478 before): the indexed backing against the same allocation's chain page by page, with exactly one, two and three node reads per lookup; 16 runs stay a chain and 17 become an index; a node allocation failing at each position frees everything; zeroing inside runs; stepped release at several budgets, on the range and the buddy allocator; each on-demand entry point refusing eager roots; a backing being freed resolving for nobody; the visit accounting; and an indexed page-backed object freed in steps with its charge falling by run pages. The worker injected a fault for each and saw the named test fail.
- *Checks (coordinator, on `d7eae39`, whose tree is the merge's).* `fmt --check`, `xtask clippy` (ratchet 236 and 86, unchanged), `xtask kernel-check` and the kernel tests pass. Boots, all `DEV_BOOT_CHECK_PASS`: `--check` (`.tmp/dev-boot/1794859649196410706`), `--check --smp` (`…9778226308360`), `--check --icount` (`…9876525465421`). On `badf93b`, before the review round: `--check`, `--check --smp`, `--check --icount` twice and `--check --icount --smp` (`…7250351648232`, `…7966461085868`, `…7380651316645`, `…7673138122749`, `…8066186750779`).
- *The measurement* (one CPU under `--icount`; thousands of guest instructions for the whole call on the 448 MiB eager object; the fragmented object has 10,171 runs and a two-level index; five boots of the lane):

| Call | Unfragmented | Fragmented | Against unfragmented | Main, fragmented (part 1) |
|---|---|---|---|---|
| create | 81,642 | 104,969 to 152,428 | +29 to +87% | 118,456 and 165,486 |
| map | 814,058 | 881,765 to 928,412 | +8 to +14% | 1,295,288 (+59%) |
| protect | 765,090 | 918,755 | +20% | 1,709,942 (+123%) |
| unmap | 720,978 | 834,818 | +16% | 1,241,618 (+72%) |
| close, as the guest sees it | 138 | 5,046 | | 9,508 |
| touch every page | 716 | 721 | +1% | 722 |

- *Against the figures part 1 set.* Met: map; the unfragmented line (within 0.1% of main's on every row); create in two boots of five. Missed: protect by 5 points of the 15% line (about 340 instructions a page) and unmap by 0.8 (about 50 a page); create in three boots of five (about 152,000, the higher of two values it takes, as main's takes 118,456 or 165,486; each is about 13,000 below main's, and why there are two is not known); the longest finalize step, 867 against 836; the close as the guest sees it. Mike, 2026-11-16, when the coordinator had stopped the merge for these and started a per-function count: "Make sure we aren't getting to caught up on instruction counts if it's just worth nanoseconds of movement". The 15% line was the coordinator's own. Sized: the protect miss is about 39 million instructions on a call of 919 million, the finalize step's about 31,000 a step. As time on hardware these are tens of nanoseconds a page and microseconds a step, by estimate only: nothing here is measured on hardware. The count was cut to the close alone, because a hold that grows with the object is a bound and not a margin. The misses stand as measured; nothing was tuned.
- *The close, counted* (an Opus worker, throwaway lane `lane/m7-count-index` at `8f07f9e` on `badf93b`, never merged; one probed boot, `.tmp/dev-boot/1794858355142034132`, 10,263 runs; tables in `.tmp/coord/ix-count.md`). The close syscall is 1.82 million instructions from entry to return, 97.7% of it five finalize steps run by its own drains (the three full ones about 411,000 each, 512 entries); taking and queueing the finalization is about 1,000. The longest hold of the runtime lock in the call is 826,000, two steps; on main the close frees every run in one hold of 9.5 million. Four more steps run at a timer gate right after the return, which is most of the rest of what the guest sees; the last third of the guest's figure fell outside the probe's window. Freeing the whole object takes 42 steps and 16.7 million instructions, 1.76 times main's inline free. An eager step costs about 783 instructions per entry visited and an on-demand step about 1,459.
- *The step report* (means per step against main's probe-carrying boots; `…9876525465421` against `…3685325317555`): map −9.0%, unmap −10.6%, protect −27.0%, create −3.7%, commit +2.9% (+3.6 to +3.7% in the three boots at `badf93b`), fill −0.1%. The finalize row now mixes eager steps with on-demand ones and does not compare. The longest step of the boot fell from 12,096 (a protect) to 4,808 (an unmap).
- *Not shown.* Hardware. A second run count or a deeper index in a guest (three levels is host-tested only). What a cursor that remembers its leaf or run would save: a walk still pays a full lookup per page, which is the 8 to 20% left. Why a commit step costs 3 to 4% more (§9).
- *Lanes.* `lane/m7-index` is merged and retired. `lane/m7-count-index` held only the diagnostic probe commit; Mike had it deleted the same day ("Delete the branch"). No lane remains.

### 12.11 Step 3b: a fragmented backing allocated and cancelled in steps: design (2026-11-16; approved by Mike the same day; part 1 and part 2's items 1 to 10 built and merged: see "Part 1 as built", "Part 2 as built" and "Item 11 as built" at the end)

**What is left after step 3, read from the code at `9114920`.**

- *The allocation is one hold.* `handle_deferred_output` (`primordial.rs`, near line 1139) calls `allocate_backing(page_count)` once, holding P alone. For a backing of N runs that is N `take_run` calls; past 16 runs it is also the root, every node (one per 512 pages), one entry write per page and N role rewrites. The create's step timing begins after it, in `zero_backing_in_steps`, so no row of the step report includes it.
- *Three cancels are one hold each.* A create stopped or left parked by an ended Thread (`settle_abandoned_call`, under T with P beneath), a zeroing that fails (`cancel_backing`, under P), and a create refused in its last hold after the backing exists (`rollback_object_backing`, under T). On an index each checks and frees every entry.
- *How long the allocation hold is has not been measured.* What bounds it from above: the fragmented create costs 23.3 million instructions more than the unfragmented one in the lower of its two values, for 10,171 runs and 114,688 pages (§12.10, part 2); that difference also holds the zeroing's and the finish's share. The longest step the check boot takes anywhere is 4.8 million. One probed boot logged a longest P hold of 21.7 million without recording where.
- *Why it matters though the check's object is small.* The hold grows with the runs, and a job chooses its own fragmentation: the probe reaches 10,171 runs with 512 MiB. Every first touch, map step and finalize step on every CPU waits for P. This is a bound, not a margin (Mike, 2026-11-16, §12.10).

**Part 1: measure the hold.** One small Deepwyrm change, kept afterwards as the guard.

1. The step report gains `backing-alloc-longest-us=<us> runs=<n> pages=<n>`: the longest single stretch spent in `allocate_backing` for a create, with that backing's runs and pages, timed with the report's clock around the call near line 1139.
2. Wyrmroot's check echoes the line; it requires nothing of it yet.
3. *The gate, in absolute terms.* Part 2 is built if the hold for the probe's fragmented object is longer than the boot's longest step (`longest-step-us`, 4.8 million instructions today). If it is shorter, the hold is no worse than a step the kernel already takes; part 2 is then not built, and Mike is asked whether the three cancels alone are worth it.

**Part 2: allocation and cancellation in steps.**

1. *A fifth root state, `EagerBuilding`.* Its entries name whole runs, gapless from page 0 to `linked`, which may be less than the root's `pages`. Nothing resolves it. The invariant check takes it as it takes `Eager`, except that the entries may end before `pages`.
2. *The first hold takes at most 16 runs, as a chain* (`begin_backing(page_count)`: today's loop, stopped after `INDEX_RUN_THRESHOLD` runs). If they cover the request, the allocation is today's chain, complete, and nothing else in this design runs: an object that fits 16 runs pays nothing new. If they do not, the allocation is *building*: the root is taken, zeroed and given the `EagerBuilding` state, and the 16 runs stay a valid chain, the *remainder*, owned by the allocation. Without index memory, or past 2^36 pages, the chain is completed in that hold as today (boot only).
3. *One step* (`extend_backing(&mut allocation)`) links runs into the index until it has linked 512 runs or 65,536 pages, or the request is covered. Each run is at most `RUN_CAP = 4,096` pages, the size of a zeroing step:
   - while the remainder holds runs, the next run comes from its tail: the tail run whole if it is at most `RUN_CAP` pages (its predecessor's link is cleared, a walk of at most 16), else its last `RUN_CAP` pages, split into a record of their own while the tail run keeps its start and shrinks;
   - then runs come from the allocator, `take_run(min(left, RUN_CAP))`.
   Linking a run is two passes, as a commit's is: the nodes its leaves need and lack are taken and zeroed first (at most 9 leaves and 3 above them, held in a local array) and given back if one fails; then the nodes are linked, the entries written, and the run given the `ObjectPage` role with `linked` as its place. A run is so either wholly in the index or not in it, and no run is ever half linked. Object order no longer follows size; nothing depends on it.
4. *Completion.* When `linked` reaches `pages` the root becomes `EagerAllocated`, one write, and the allocation is what part 2 of step 3 makes today. Zeroing and finishing are unchanged.
5. *The create call.* `zero_backing_in_steps` gains the building steps before the zeroing steps, in the same loop shape: a safe point, then P for one `extend_backing`. They are timed as create steps, so the report covers them. A yield parks the call with its allocation as now; a Stop abandons it. A step that fails (no frames for a run or a node) ends the create with `NO_RESOURCES` through item 6.
6. *Nothing cancels an index whole.* An allocation or backing that will not be used is *abandoned*: its remainder chain is freed (at most 16 runs); a complete chain is freed as today; an index, building or complete, has its root set to `EagerFreeing` with `pages` set to `linked`, one write, and is queued as an *owed backing*. A root with nothing linked is freed at once. The three cancels above and the failed step all end here.
7. *Owed backings are freed by the finalize step.* `MemoryObjectAuthority` keeps them in a fixed array beside the owed objects; `finalize_owed_step` serves them after the objects, from the same budget, with `release_index_step`, and frees the root when the cursor reaches the end. `finalization_owed` counts them, so the idle step and §10.19's wake cover them.
8. *An owed backing stays charged.* Today an abandoned create's reservation ends when its frames are freed, in the same hold. Freed in steps, the frames would be held uncharged, and a job could abandon creates faster than they drain. So the Thread's reservation is re-keyed to the owed backing in the hold that abandons it, with the pages linked, lowered by each step and ended with the root. The registry's `reserved` slots take a key that is a Thread or an owed backing. The owed array has as many entries as there are reservation slots and each owed backing holds one, so the array cannot overflow. A create that finds every slot held is refused with `NO_RESOURCES` (today the code documents that as impossible, since only Threads hold slots).
9. *Removed.* The conversion (`index_allocation`), `take_eager_index` and `take_index_nodes`: nodes are now made as runs are linked. `allocate_backing` stays as begin plus steps to completion in one call, for the boot allocator and host tests; no syscall reaches it.
10. *`manager.rs`* is brought under 1,500 lines by moving the object-backing grant functions it holds to a file of their own (§9).
11. *One finalize step in one hold of the runtime lock* (added 2026-11-16: Mike had the item scheduled, decision 3 below). The count of §12.10 saw two finalize steps inside one hold taken at `with_synchronized_runtime_at_safe_point`, and five drains in one close. The worker first finds, by reading, which callers drain twice in one hold, and says so before changing anything. The change: a hold of the runtime lock runs at most one finalize step, however many drains it makes; a drain after the first skips the step and leaves the work owed. The step report gains `finalize-steps-in-one-hold longest=<n>`, which the check then requires to be 1.

**Tests (host).** A backing of 16 runs is a chain after the first hold and one of 17 is building; a building index is refused by every lookup and every on-demand entry point; steps at the budgets link exactly the runs the rule gives, and the result resolves every page to a distinct frame, zeroes and frees like part 2's; a tail run over the cap is split and the chain stays whole after each split; a node or a run failing at each position leaves the index as it was before that run; an abandoned building index, a complete unzeroed one and a rolled-back backing are each freed by owed steps, their reservation falling by the pages freed and ending with the root; with every reservation slot held a create is refused; the invariants hold after every step. Each test is seen to fail on an injected fault.

**What it is held to** (one CPU under `--icount`, the check's fragmented object):
- no single hold in its create, the building steps included, longer than the boot's longest region step, with `backing-alloc-longest-us` showing the first hold at 16 runs;
- the unfragmented object's lines as they are now, within 1%: it takes the same code as today;
- the fragmented create's total is reported, not gated: it gains about 23 safe points, and its node allocations move from the first hold into the steps.
A miss of the first is a bound and stops the merge. The others are sized in instructions before anyone acts on them.

**Not in this step.** The on-demand index. Compaction (step 4). Making a run of several pages cost one entry.

**Decisions this asked of Mike, and his answers (2026-11-16: "1. Approved 2. Approved 3. Schedule it").**
1. Approve the two parts in this order: the measurement, then the build if the gate says so. *Approved.*
2. The defaults taken: runs capped at 4,096 pages, a step of 512 runs or 65,536 pages, and a create refused when every reservation slot is held. *Approved.* As built, a step's page limit is 32,768: at 65,536 a step missed the bound this design holds it to (part 2 as built).
3. Accept, or schedule otherwise: two finalize steps can share one hold of the runtime lock (826,000 instructions for two eager steps, counted once; an on-demand step is about twice as long, so about 1.7 million there, which is not counted; §9). It is bounded and below a region step, so this design as first written did not change it. *Scheduled: it is item 11 of part 2.*

**Part 1 as built and measured (2026-11-16).** Deepwyrm `1f01518` merges `b2d0bd3`, built by an Opus worker (Claude Opus 5.5) from the coordinator's brief; unsigned, to be re-signed before any push. The step report prints `backing-alloc-longest-us=<us> runs=<n> pages=<n>` after `backing-runs`: the longest `allocate_backing` call a create made, timed alone, with the runs and pages of the allocation it returned. The three are one packed atomic word (24 bits of microseconds, 20 of runs, 20 of pages, each clamped: an object past 4 GiB or a million runs reads as the maximum). Report only.

- *Differs from the design.* Wyrmroot's check does not echo the line yet. The coordinator reads it from the serial log; the echo comes with part 2, where the check gains a requirement on it.
- *Review (coordinator, Claude Mythos 5.2).* Read whole. No defect: two clock reads around the one call, a failed call and a missing clock not recorded.
- *Checks (coordinator, on `b2d0bd3`).* `fmt --check`, `xtask clippy` (ratchet 236 and 86), `xtask kernel-check` and 1,497 kernel tests pass. Boots, both `DEV_BOOT_CHECK_PASS`: `--check` (`.tmp/dev-boot/1794865046045511773`) and `--check --icount` (`…5174316806370`); the worker's own icount boot is `…4645039990453`.
- *The measurement* (one CPU under `--icount`): the fragmented object's allocation is one hold of **21.6 million instructions** (`backing-alloc-longest-us=21623 runs=10171 pages=114688`, the same in both icount boots). The longest step of that boot is 4.8 million (`longest-step-us=4808 call=unmap`). The fragmented create costs 23.2 million more than the unfragmented one in that boot, so the allocation hold is nearly all of the difference. In the plain boot the hold is 11.3 ms of QEMU wall time.
- *The gate.* The hold is 4.5 times the longest step: part 2 is built.
- *Lanes.* `lane/m7-alloc-hold` is merged and retired.

**Part 2 as built and measured, items 1 to 10 (2026-11-16).** Deepwyrm `42159ae` merges `234f1ca`, `c807207`, `123243e`, `e99b716`, `d41f058` and `3dd19cc`, built by an Opus worker (Claude Opus 5.5) from the coordinator's brief; unsigned, to be re-signed before any push. No ABI changed. Item 11 is not in it.

- *What it is.* A create's first hold (`begin_backing`) takes at most 16 runs. If they do not cover the request, a root is taken in the `EagerBuilding` state and the runs are the allocation's remainder. Each building step (`extend_backing`, in the new `frame_roles/build.rs`) links runs at the object page reached so far, the remainder's tail first and then runs from the allocator, until it has linked 512 runs or 32,768 pages. The create call runs the building steps before the zeroing steps in the same loop, each a create step with a safe point before it. An allocation or backing that will not be used is abandoned under the runtime lock with the paging lock beneath: an index with runs linked becomes an `OwedBacking`, queued in `MemoryObjectAuthority` and freed by the finalize step after the owed objects. Its create's reservation passes to it in the same hold and falls by the run pages each step frees.
- *Differs from the design.*
  - A step's page limit is 32,768, not 65,536 (see the measurement).
  - Item 10 moved the page-table functions out of `manager.rs` (to `frame_roles/tables.rs`, a pure move), not the object-backing grant functions the design names: the coordinator's brief chose them as the larger and more separate group. `manager.rs` is 875 lines.
  - A run from the allocator holds the `AllocatedUninitialized` role while its nodes are taken, since they would otherwise take the same free slot.
  - `RootUse` gains `Building` and `Unfinished`; `EagerIndex`, `write_run_entries` and `node_at` stay, since linking uses them.
  - A create the adapter rolls back is now abandoned inside its last hold of the runtime lock for every kind of backing. A chain or an on-demand root is still freed whole there (at most 16 runs, or one page); before, that was done under the paging lock alone after the hold.
  - A rolled-back backing's reservation is made anew in that hold, with the creating process's charge tag, because the Thread's own reservation has to end before the adapter admits. The Thread's slot was freed in the same hold, so a slot is free.
  - The live code that allocated or cancelled a backing whole is removed (`user_access::allocate_backing`, `allocate_zeroed_backing`, `cancel_backing`, and the `MemoryObjectBackingAccess` impl for the live address space). `cancel_backing_allocation` stays for `allocate_backing`'s own failure path and the boot allocator.
- *Review and security review* (coordinator, Claude Mythos 5.2, of `200e86c..3dd19cc`; the author was the worker). `build.rs` read whole; the diffs of `chain.rs`, `index.rs`, `frame_roles.rs`, `object.rs`, `object/mod.rs`, `primordial.rs` and `user_access.rs` read whole; the tests read in part. No defect found. Checked: a run is linked wholly or not at all (every failure comes before the first write of that run, and nodes taken are given back); the node array cannot overflow (at most 8 leaves and 2 upper nodes for a run of 4,096 pages, against 12 places); a building root resolves for nobody; splitting a run rewrites one record whose start does not change, and the invariant check compares every pair of records for overlap and the allocator's totals; the levels of a root are always read from its record, so a root abandoned with fewer pages than its levels cover frees correctly (the coordinator asked for the test of this, `3dd19cc`); an owed backing is charged from the hold that abandons it until its root is freed, and the reservation cannot be lowered below zero without a panic; the owed array has one entry for each reservation slot; the Thread of an abandoned create still holds its reservation in every caller of `settle_abandoned_call` (nothing else ends one); the lock order, runtime lock then paging lock, is the existing one. Not shown by any test: the panics on a full owed array or a missing reservation, which are argued from the code. One risk kept and scheduled (§9): owed backings hold reservation slots, so a job can delay other processes' creates.
- *Tests.* 1,508 kernel tests (1,497 before): seven of the role manager's in `build_tests.rs`, one of the registry, two of the authority, each seen by the worker to fail on an injected fault, and the coordinator's added case. Seven tests of `indexed_tests.rs` changed because object order no longer follows chain order.
- *Checks (coordinator).* On `d41f058`: `fmt --check`, `xtask clippy` (ratchet 236 and 86), `xtask kernel-check`, 1,507 kernel tests; boots, all `DEV_BOOT_CHECK_PASS`: `--check` (`.tmp/dev-boot/1794868757314560575`), `--check --smp` (`…8887309629927`), `--check --icount` (`…8984570802532`). On `3dd19cc`, which adds one test and no kernel code: `fmt --check` and 1,508 kernel tests. The merge's tree is `3dd19cc`'s.
- *The measurement* (one CPU under `--icount`, thousands of instructions; the coordinator's boot at `d41f058`):

  | | before (`1f01518`) | now |
  |---|---|---|
  | first allocation hold, fragmented | 21,623 for 10,171 runs | 13 for 16 runs |
  | longest create step | 3,580 | 3,597 |
  | longest step of the boot | 4,808 (unmap) | 4,795 (unmap) |
  | fragmented create, whole | 118,456 and 165,486 | 107,236 |
  | unfragmented create, map, protect, unmap, close | 81,751, 813,443, 764,465, 720,358, 138 | 81,931, 817,597, 768,749, 724,600, 138 |

  The unfragmented lines are within 0.6% of the plan's. The fragmented object's map, protect and unmap are as in §12.10 (928,098, 918,476, 834,539). Its close reads 5,031 here and 3,350 in the worker's boot at `e99b716`: the close path is not changed by this merge, and the figure follows how many finalize steps land in the call, which item 11 is about.
- *The bound was missed once.* At `e99b716`, with a step of 65,536 pages, the longest create step was 6,065 thousand instructions against an unmap step of 4,797 (the worker's boot, `…7656868894580`). With the limit at 32,768 it is 3,597, the length of a zeroing step, so a building step is no longer the longest create step; how long it is by itself is not reported. The cause is inferred, not counted: each entry written looks its node's direct-map address up again, about 92 instructions an entry, and 65,536 of them is 6.03 million (§9 schedules the lookup with step 4).
- *Not shown.* Abandonment in a guest: no boot stops or fails a fragmented create, so the owed-backing path runs only in host tests. Two or more CPUs building at once (the SMP boot passes; it does not time steps under `--icount`). Hardware.
- *What is left of step 3b.* Item 11, with `memory/object.rs`'s split (§9), and Wyrmroot's check echoing `backing-alloc-longest-us` and requiring `finalize-steps-in-one-hold longest=1`.
- *Lanes.* `lane/m7-stepped-alloc` is merged and retired.

**Item 11 specified from the code (2026-11-16, read at `42159ae`).** The design left the reading to the worker; the coordinator did it, so the worker gets a finished change.

- *Which callers drain twice in one hold.* `drain_finalizers` (`primordial.rs`) runs one finalize step each time it is called, and one hold of the runtime lock calls it from up to four places: (a) `service_q35_retirement_at_bsp_safe_point`, at the start of every hold `with_synchronized_runtime_at_safe_point` takes on the BSP (the report's `gate` source); (b) `service_pending_timer_expiries_on_bootstrap`, which most call paths run next on the BSP and which drains whether or not a timer expired; (c) a call's own drains inside the hold (`drain_step_finalizers` for a call in steps, the page fault's drain when a touch is refused, the rendezvous and retirement paths); (d) `end_hold(Return)` when the hold pushed releases. On one CPU, which is the BSP, (a) and (b) alone are two steps in every such hold. This is read, not counted; the new report line counts it.
- *The change.*
  1. A small type, `HoldStepBudget`, in `syscall/hold_end.rs`: `take()` is true once per hold, `end()` returns how many steps the hold took and clears it. The runtime core holds one for finalize steps.
  2. The carrier's `finalize_owed_step` runs a step only if finalization is owed and `take()` allows it. Skipped, it still reports finalization as owed and returns `true`, so the work stays owed for the next hold.
  3. `check_hold_end`, which the guard runs as it releases the lock, calls `end()` and gives the count to the step report.
  4. The loop that completes every owed finalization as the system ends (`while self.finalize_owed_step() {}`) keeps running many steps in its one hold: it calls a variant that does not ask the budget and is not counted.
  5. The step report gains `finalize-steps-in-one-hold longest=<n>` after `finalize-steps`: the most steps one hold ran since boot.
- *What does not change.* The release step and the teardown step still run in every drain; they are not counted here. A touch refused while finalization is owed still returns `Released` and comes again: if its hold's safe point already ran the step, the drain for the touch skips it, and the next hold's step frees more. Each such hold frees one step's worth, so the touch still ends.
- *`memory/object.rs`* (§9) is brought under 1,500 lines first, as a pure move: the owed-finalization queue and steps to `memory/object/owed.rs`, and the release-on-unmap step with its two release-list types to `memory/object/release.rs`.
- *Tests.* `HoldStepBudget` on the host; the report line's tally on the host. The carrier is not host-testable, so the behaviour is checked in the guest: Wyrmroot's check requires `finalize-steps-in-one-hold longest=1`, and requires `backing-alloc-longest-us` to show at most 16 runs.
- *What it is held to.* The line reads 1 in the plain, SMP and icount boots. The check's lines move by less than 1% where finalization is not involved. The fragmented close, which carried up to five steps, becomes shorter and its object takes more holds to free: the longest wait for a finalization to complete (`finalize-wait-longest-us`) is reported before and after, and a wait that grows by more than the number of steps moved out of the close is stopped and looked at.

**Item 11 as built and measured (2026-11-16).** Deepwyrm `2ebf6ba` merges `0663c9f`, `2f9cfa1` and `57813b4`; Wyrmroot `b53b404` merges `6e38bd9`. Each by an Opus worker (Claude Opus 5.5) from the coordinator's brief; unsigned, to be re-signed before any push. No ABI changed. Wyrmroot's check now needs a Deepwyrm at `2ebf6ba` or later, which `dev-boot` builds from the local checkout. The pair tested is Deepwyrm `57813b4` with Wyrmroot `6e38bd9`, whose trees the two merges have.

- *What it is.* `HoldStepBudget` (`syscall/hold_end.rs`) counts the finalize steps a hold has run. The carrier's `finalize_owed_step` runs a step only while the hold has run none; otherwise it leaves finalization owed. The count is kept where a step actually runs, so a step that did not ask would show. `check_hold_end` gives the count to the step report and clears it. The report prints `finalize-steps-in-one-hold longest=<n>` after `finalize-steps`. The system-end loop runs its steps without asking and discards its count before its hold ends; the report is printed after that hold (`power::soft_off_then_halt` needs the lock released), so without the discard the line would have held the loop's count.
- *The coordinator's reading was confirmed by the worker,* and every acquisition of the runtime lock ends through `check_hold_end` (the guard's `Drop`), so no other reset was needed.
- *Differs from the specification.* The budget sits in a `Cell`, because `check_hold_end` has only `&self` and changing the trait would have touched a UI stub and test impls. As first built the line counted the budget's own flag and could only read 0 or 1; the coordinator had it changed to count steps run (`57813b4`). `take_finalization` stays in `object.rs`: it takes every kind of finalization. `0663c9f`'s message gives `object.rs` as 1,392 lines; it is 1,399.
- *Wyrmroot's check* (`tools/xtask/src/dev_boot/memory.rs`): `backing_alloc` requires the `backing-alloc-longest-us` line to parse and show at most 16 runs; `finalize_hold` requires `finalize-steps-in-one-hold longest` to be exactly 1, and fails on 0 too. Every step line was already echoed, so the echo the design asked for needed no change.
- *Review (coordinator, Claude Mythos 5.2).* Both diffs read whole. No defect. The split is a pure move (the old file's lines against the three new files). A touch refused while finalization is owed still ends: each hold that serves it frees one step's worth before or after the refusal.
- *Tests.* 1,510 kernel tests (1,508 before): the budget, and the report's tally and line, each seen by the worker to fail on injected faults. Wyrmroot: two tests of the two rules, seen to fail on four faults; 86 and 5 xtask tests pass for the coordinator.
- *Checks (coordinator, on the pair).* Deepwyrm `57813b4`: `fmt --check`, `xtask clippy` (ratchet 236 and 86), `xtask kernel-check`, 1,510 kernel tests. Boots run from Wyrmroot `6e38bd9`, all `DEV_BOOT_CHECK_PASS` with both new rules met: `--check` (`.tmp/dev-boot/1794872130581298910`), `--check --smp` (`…2268153508492`), `--check --icount` (`…2372919627762`). Deepwyrm `2f9cfa1` was also checked and booted three times with Wyrmroot `3ffdee3` before the counting change.
- *The measurement* (one CPU under `--icount`, thousands of instructions; before is the coordinator's boot at `d41f058`):

  | | before | now |
  |---|---|---|
  | most finalize steps in one hold | not reported (two read from the code on the BSP, two counted once in §12.10) | 1 |
  | fragmented close | 5,031 | 3,380 |
  | longest fill step | 1,736 | 867 |
  | longest commit step | 2,746 | 1,949 |
  | longest wait for a finalization to complete | 355,029 | 305,834 |
  | finalize steps in the boot | 3,096 | 3,164 |
  | unfragmented create, map, protect, unmap, close | 81,931, 817,597, 768,749, 724,600, 138 | 81,960, 816,143, 767,290, 723,181, 138 |

  The fragmented object's create, map, protect and unmap are within 0.4% (106,832, 928,103, 918,495, 834,558). The wait did not grow, which was what this item was held to. Why fill and commit steps are shorter is inferred (their holds no longer carry a second finalize step), not counted. The unfragmented create read 84,013 in one of four icount boots of this code and 81,886 to 81,960 in the others; the cause is not measured.
- *Not shown.* How many holds a close takes, and why the close is 3,380 and not shorter. Two CPUs under `--icount`. Hardware.
- *Lanes.* `lane/m7-finalize-hold` and `lane/m7-check-holds` are merged and retired. Step 3b is complete.

### 12.12 Step 4: cheaper paths, and whether to compact: design (2026-11-16; approved by Mike the same day)

Read for this design, at Deepwyrm `14b0c34` (the re-signed `290c108`): `memory/physical/buddy.rs` in full; every caller of the role manager's and the allocator's allocation entry points (`allocate`, `allocate_below`, `allocate_largest_aligned`, `allocate_run`, `begin_backing`, `allocate_on_demand_backing`); `arch/x86_64/mm/direct_map.rs`'s lookup; `DirectMapIndexMemory` in `arch/x86_64/mm/activation.rs`; `frame_roles/index.rs`'s entry writer and release step; `memory/object.rs`'s `dma_physical_range`; `kernel/build.rs`'s assembler invocation; §12.5 and §12.6's counts.

**What the code says.**

- *Nothing a running system asks for needs more than one contiguous page.* Page tables, roots, journal pages, and index roots and nodes are each `allocate(1)`; the IOMMU's tables come from a pool of single pages. An eager backing takes whatever runs exist (steps 3 and 3b). An on-demand backing commits single pages. A DMA mapping resolves its pages through the role manager and "may lie in several runs" (`dma_physical_range`). Kernel stacks, thread contexts and IPC buffers come from pools sized at boot. The only requests for an aligned or large run (`allocate_largest_aligned`, the AP trampoline's `allocate_below`) are made at boot, before any job runs.
- *The check already shows this in a guest.* Its fragmented probe leaves free memory in holes of one and two pages, then starts a process and creates, maps, touches, protects, unmaps and closes a 448 MiB object there, in 10,191 runs (§12.10, §12.11).
- *User mappings use no large pages* (nothing in the journal, the publisher or the regions maps a user range with a 2 MiB entry). Contiguous memory therefore buys a mapping nothing in the TLB today.
- *So §6.8's trigger for compaction has no instance.* It said compaction "runs when a large request fails, before the OOM path". No request can fail for fragmentation alone.
- *What fragmentation still costs is per run, and it is measured* (one CPU under `--icount`, the coordinator's boot `.tmp/dev-boot/1794872372919627762`; the same 448 MiB object in 10,191 runs against one run):

  | call | one run | 10,191 runs | extra per page |
  |---|---|---|---|
  | create | 81,960 | 106,832 | 217 instructions |
  | map | 816,143 | 928,103 | 976 |
  | protect | 767,290 | 918,495 | 1,318 |
  | unmap | 723,181 | 834,558 | 971 |

  The first three columns are thousands of instructions. An estimate, not a measurement: at one to three instructions a nanosecond the worst of these is about half a microsecond a page.
- *The free path, as read and as counted so far.* Freeing one page through the role manager is `free_index_slot` (123 instructions), `vacate` (238) and the allocator's `free_run` (682 to 686), by §12.6's count. Inside `free_run` nothing is counted yet. Read, it does three things: finds the initial range (`range_index`), checks for a double free (`overlaps_free_in`: the tags of the freed pages, then one probe for each order upward, up to 40, each computing a position), and merges (`insert_block`: a position, a tag compare and an `unlink` for each merge). Which of the three holds the instructions is not known and this design does not guess.
- *Reading or writing an index entry looks its node's address up again every time.* `DirectMapIndexMemory::word` calls `DirectMap::virtual_address`, a binary search over the direct map's ranges, for every `read` and `write`. A walk reads one entry at each level, so every page a map, protect or unmap step resolves through an index pays it two or three times; a building step pays it once for each entry written (about 92 instructions an entry, inferred in §12.11).
- *The kernel build already runs the pinned clang* (`DEEPWYRM_CLANG`, for the assembly sources), so compiling a C file for the kernel needs flags, not a new tool. The host test build would need the host clang that `tooling/host-rust-toolchain.toml` pins.

**Part 1: count.** Throwaway lanes, never merged, as §12.6's were. One Opus worker.

1. *Probes* around: `Buddy::free_run` and, inside it, `range_index`, `overlaps_free_in` and `insert_range`; `Buddy::allocate_run`; `vacate`, `occupy`, `free_index_slot`, `take_index_frame`; `DirectMapIndexMemory::word` (calls and instructions); `index_walk` and `index_entry`. Reported per kind of step: an eager finalize step, an on-demand finalize step, a commit step, a map step on the fragmented object, and a building step. Two one-CPU `--icount` boots, to see what moves between boots.
2. *The buddy's free and allocate paths three ways,* on the same boot's workload, each behind the same Rust interface so the same host tests drive all three:
   - as they are;
   - in Rust with the bounds checks of the merge loop and the list links removed (`get_unchecked` under the invariants I1 to I6, each use documented), to see what the checks cost;
   - in C: one file, `memory/physical/buddy_free.c`, the same algorithm over the same arrays (`tags`, `links`, `bases`, `heads`, `nonempty`), called through `extern "C"`, compiled by the build's clang with the kernel target's code model and feature flags (no red zone, no SSE, kernel code model; the worker reads them from the target specification rather than guessing).
   The result is a table: instructions per free of one page and per allocation of one page, for each of the three.
3. *Nothing is tuned in this part.* It ends with the tables and the worker's note of anything the probes changed (inlining moves, as in §12.6).

**Part 2: the cheaper paths.** Built from the counts. The candidates are specified now so that the worker gets a finished change; each has the count that selects it.

1. *A free bitmap for the double-free check* (built if the check is 100 instructions or more of a one-page free). One bit per allocator page, by position, set exactly while the page lies in a free block; carried in `BuddyStorage` beside the tags (32 KiB per GiB of RAM). `free_run` tests the bits of the freed range, a word at a time, in place of the tag scan and the upward probes; `take` clears a run's bits and `insert_range` sets them, a word at a time. `Buddy::check` gains the invariant (I7: a bit is set exactly for the pages of free blocks). The defence stays exact and no longer grows with the address.
2. *One address lookup for a node, not one for an entry* (built in any case: it is the scheduled row of §9). `IndexMemory` gains `write_run(node, first_entry, count, value)`, with a default that loops `write`, so the host models need no change; `write_run_entries` and the release step's entry clearing call it once for a leaf. For reads, which cannot be batched, the lookup itself is made cheap: when the index memory is installed, every initial allocator range is checked once to lie in the direct map, and `word` then adds the base after comparing the address against the direct map's lowest and highest mapped byte (two comparisons in place of the search). The safety argument does not change: the trait's contract is already that the role manager passes only pages it owns.
3. *Narrow writers for the role slot* (built if `vacate` or `occupy` is still above 150 instructions): `vacate` for a slot whose role is known not to be of PML4 level and to carry no table count, and the matching `occupy`, as §12.6 gave the readers. `slot.rs` stays the only code that touches a slot's fields.
4. *The language of the buddy's free and allocate paths.* Chosen from part 1's table by a rule fixed now: C is taken only if it costs at least 10% and at least 50 instructions less per free than the better of the two Rust forms. Otherwise the better Rust form is taken (the unchecked one only if it wins by the same margin over the checked one; unchecked indexing in the allocator is its own risk). The reason for a margin: C in the allocator means a second language and an FFI boundary in the code every frame passes through, a C compile in the kernel's and the host tests' pinned builds, and the loss of the borrow checker over the allocator's arrays. If C is taken, the design of its build (flags, the host build, how the pinned clang is named, the lint and review rules for the file) is written and approved before it is merged.

*What part 2 is held to* (one CPU under `--icount`):
- a finalize step costs no more than 635 thousand instructions on the workload §9 measured, the figure of the kernel before M7;
- a commit step costs no more than it did before the index (§9: 1,600 to 2,000 instructions a step less than now);
- writing an index entry while building costs 20 instructions or fewer, so a building step of 32,768 pages is under one million;
- reported, not gated: the fragmented object's extra per page on map, protect and unmap, and the three paths' counts.
A miss of one of the first three is sized in instructions and reported before anyone acts on it; none of them is a bound that grows.

**Part 3: page migration is not built unless Mike decides otherwise.** The coordinator's recommendation is (a).

- *(a) M7 closes without compaction.* §6.8's third item is recorded as having no trigger: no request needs contiguity, the check shows a guest working in fully fragmented memory, and what fragmentation costs is the per-run overhead above, which part 2 lowers directly. Three things would reopen it, and on this choice each is written into §9 so it is not lost: user mappings with 2 MiB pages; a device that needs contiguous DMA with no IOMMU; or a per-run cost that part 2 cannot remove and that a job is shown to feel.
- *(b) Build migration now, as background defragmentation.* What it takes, as a sketch and not a design (the pins named here were not read for this section): a migration of one object page takes a destination frame; finds every mapping of the page through the object's leases; makes each not present through the journal and shoots the TLBs down on every CPU running that address space; copies; rewrites the page's run in the object's chain or index (a run of several pages must first be split); republishes the mappings; and frees the source. It must refuse a page that an in-flight call has pinned (an output pin held across holds, an atomic wait's pin, a parked call's translations), a page an IOMMU table names, and a page being committed. Each refusal is a place where a missed case is a use after free in another process's memory. It would buy back at most the last three rows of the table above for an object whose memory was fragmented when it was created, at the cost of a copy and a shootdown for each page moved.
- *Why (a).* The mechanism in (b) is the riskiest kind the kernel has (it changes what a live mapping names, on several CPUs, around every kind of pin), and nothing asks for it. CLAUDE.md §6 keeps a kernel mechanism for a need that exists.

**After step 4, M7 is at its exit:** the buddy allocator, the smaller role table in pieces, the index, stepped allocation, and the cheaper paths. Its milestone-tier run is named when Mike closes it.

**Decisions this asked of Mike, and his answer (2026-11-16: "Approve all four").** Each is approved as written, and for the fourth the choice is (a).
1. Approve part 1, the count, including the C build of the buddy's free and allocate paths in a throwaway lane.
2. Approve the language rule of part 2 item 4 (C only for a saving of at least 10% and 50 instructions per free), or set another.
3. Approve part 2 being built from the counts by the rules above without another approval round, coming back first only if the counts point somewhere the candidates do not cover.
4. Compaction: (a) close M7 without it, with the three reopening conditions in §9 (recommended), or (b) have the migration design written next.

**Part 1 as counted (2026-11-16).** By an Opus worker (Claude Opus 5.5) in the throwaway lane `lane/m7-count-paths` (HEAD `18d109b`, never merged), from the coordinator's brief. One CPU under `--icount`; every figure is guest instructions from probe pairs, with the probes' own cost taken out (an empty probe reads 4 and costs the code around it 49; calibrated in each boot). The coordinator recomputed the free path's rows from the `[count]` lines of the three logs and they agree. Boots, all passing: `.tmp/dev-boot/1794875706146221115` and `…6028895599452` (Rust as it is, twice: per-call figures agree within 1%), `…6342148414581` (Rust without bounds checks), `…6662982119313` (C). The 1,510 kernel tests pass for each of the three, the C paths included: the host build compiled the C file with the pinned host clang.

- *Freeing one page* (1.38 million calls in on-demand finalize steps), per call:

  | | Rust as it is | Rust, no bounds checks | C |
  |---|---|---|---|
  | `free_run`, whole | 705 | 599 | 459 |
  | finding the range (`range_index`) | 40 | 41 | 39 |
  | the double-free check (`overlaps_free_in`) | 439 | 389 | 237 |
  | merging (`insert_range`) | 186 | 125 | 154 |
  | the rest | 41 | 45 | 29 |
  | whole, without the check | 267 | 211 | 222 |

  The check is 62%, 65% and 52% of a free. Why the C check is cheaper than Rust's without bounds checks is not measured.
- *Allocating one page* (1.2 million calls in commit steps): 252, 198 and 240.
- *The role slot.* `vacate` 110 to 128, `occupy` 180 to 203, `free_index_slot` 109 of its own.
- *Index node access.* `DirectMapIndexMemory::word` costs 70 instructions from a read and 69 from a write, every call. Writing one entry while building costs 126 in all (69 for the address, 47 in `write_run_entries` itself, the rest probes' neighbours); §12.11's inferred 92 was low.
- *A walk* (`index_walk`) costs 520 instructions on the fragmented object, 288 of them its own, 140 the two address lookups, 92 the two entry checks. **A map or unmap step walks three times for each page and a protect step four times** (1,542 and 2,060 walks for a step of 512 pages). The on-demand finalize step walks once for each entry it frees (509 walks and 481 frees a step).
- *Where a step's instructions are* (own instructions of the probed functions, per step):
  - on-demand finalize: the double-free check 211 thousand, walks 150, merging 89, address lookups 112, `vacate` 62, `free_index_slot` 52, entry checks 48;
  - commit: zeroing and taking the frame 11.3 thousand, walks 7.2, allocation 3.7, address lookups 4.4, `occupy` 3.0;
  - map on the fragmented object: walks 444 thousand, address lookups 216, entry checks 142;
  - building: address lookups 360 thousand, `write_run_entries` 245, `occupy` 87, allocation 77.
- *What the probes changed.* A probed finalize step costs 15% more than the probes' own cost explains, and a fragmented map step 5%; the worker supposes inlining and did not show it. The tables say where the cost is, not its exact size, as in §12.6.
- *The C build.* One file of 358 lines, compiled by the build's clang (22.1.8, the pinned host clang's binary) with the kernel target's flags read from the target specification (kernel code model, no red zone, no SSE or x87, soft float, PIE); no stack-clash protection (clang does not offer it for this target). It depends on a Rust slice field being laid out as pointer then length, which Rust does not promise; the worker checks it at seed time.

**What the counts select, by §12.12's rules.**
1. *The free bitmap is built:* the check is 439 instructions of a one-page free, against the rule's 100.
2. *The node access change is built* (it was unconditional): in progress in `lane/m7-node-access`.
3. *No narrower slot writer is built.* `occupy` is above the rule's 150, but the narrow `occupy_slot` and `vacate_slot` the rule had in mind already exist (§12.6 item 3); what is left of `occupy` is the start index and the packing, which the count does not split. It is 87 thousand instructions of a building step and 3 thousand of a commit step.
4. *The language is not chosen yet.* Read to the letter the rule takes C: 459 against 599. But 237 of C's 459 and 389 of Rust's 599 are the check that item 1 replaces whatever the language, and on the rest C (222) is behind Rust without bounds checks (211), as it is on allocation (240 against 198). The rule was written for the path that ships, so the three are being counted again with the bitmap in place, and the rule is applied to that table.
5. *Two things the candidates do not cover,* put to Mike before they are built (decision 3):
   - **A place in the index for `BackingCursor`.** The journal and the publisher already resolve pages in order through a cursor that makes a chain cost one step for each run crossed; for an index root `resolve_at` ignores it and walks from the root for every page. The cursor would remember the leaf and the run it last resolved; the next page then costs a check of that run, or of that leaf and one entry read, in place of a walk. As now it would hold no borrow and grant nothing: each use checks the leaf and the run by identity against the head. Not measured: by the counts above a walk is 520 instructions and its replacement about two entry checks and a read.
   - **The release step walks once for a leaf,** not once for each entry it frees, inside its one exclusive call.

**Mike's correction of the measure (2026-11-16).** On the tables above: "You keep counting raw instructions like that matters above performance. I don't care if C takes 1k instructions to do what rust does in 500 if it's better/faster". He is right, and it changes how this step decides.

- *What an instruction count is good for.* Finding where work is, and bounds that grow with size (§12.11). It is not speed: cache misses, branch mispredictions and how the CPU overlaps the work decide time. The tables of part 1 stay as a map of where the work is. Nothing in them is a cost in time, and no rule or target of this step is stated in instructions any more.
- *The language rule, as Mike then set it* (2026-11-16): "C gets picked if it meets or beats Rust, Rust only gets picked if it beats C. I dont care by what margin, it could be 2%." So the buddy's free and allocate paths are built in C unless a Rust form is faster by measured time on real hardware; a tie goes to C and there is no margin. This replaces the 10% margin of item 4, which the coordinator had first carried over into time. The first table's reading ("C behind Rust without bounds checks once the check is gone") was an instruction count and decides nothing.
- *How time is measured.* QEMU TCG wall time does not compare builds (§12.5), so the check boots give no time. Two ways exist:
  - *natively on the host,* for code that builds there: the allocator's three forms are being benchmarked on the development machine (an AMD Ryzen 7 9800X3D), the same sources at the kernel's optimisation level, a million or more operations a batch on an allocator of 4 GiB and more, pinned to one core, in nanoseconds per operation with cycle, cache-miss and branch-miss counts where `perf` allows. What a hosted build cannot match of the kernel's (no SSE, the kernel code model) is reported with it;
  - *the guest under KVM,* for whole steps: `/dev/kvm` is not open to the development user (it is group `kvm`), so at first that meant the designated VM (CLAUDE.md §10) or Mike opening `/dev/kvm`. Mike added the user to the `kvm` group the same day. `dev-boot` gets a `--kvm` mode for timing (QEMU's `-accel kvm` with the host's CPU; the emulated IOMMU's interrupt remapping needs the split irqchip), and until the user's session is renewed the harness is run through `sg kvm`.
- *The targets of part 2* (a finalize step, a commit step, an index entry written) were instruction counts. They become: each change is shown faster, or not slower, by time where time can be measured, and is otherwise reported as work removed, not as speed.


**Node access as built (2026-11-16).** Deepwyrm `65d03fe` merges `19f6f1c` (part 2 item 2), by an Opus worker (Claude Opus 5.5); reviewed and re-verified by the coordinator on `19f6f1c`: fmt, clippy (236 / 86), kernel-check, 1,512 host tests, and the plain, `--smp` and `--icount` boots. `IndexMemory::write_run` writes or clears a leaf segment with one node lookup, and `DirectMapIndexMemory` checks once, when it is made, that every initial allocator range is in the direct map and then reaches a node by address. Under `--icount` the fragmented create fell from 106,832 to 96,928 thousand instructions and the longest step from 4,806 to 4,526: work removed. It has not been timed on hardware by itself.

**The timing mode as built (2026-11-16).** Wyrmroot `da9115b` merges `c7b22e7` and `24fe5b1`, by an Opus worker; reviewed and re-verified by the coordinator (fmt, clippy, 92 + 5 `xtask` tests, one `dev-boot --check --kvm` boot of Deepwyrm `65d03fe`). `dev-boot --kvm` runs QEMU with `-accel kvm -machine q35,kernel-irqchip=split -cpu host,migratable=no,+invtsc`; it is refused with `--icount`, needs `/dev/kvm` read-write, prints step means in nanoseconds and ends its pass line in `kvm=1`. Two things were found on the way:

- *The clock.* With `-cpu host` alone the guest saw no invariant TSC, the kernel timed by the ACPI PM timer, and short steps read slower than under the emulator (a fill step 29 µs). With the invariant TSC shown the kernel reports `clock=tsc` and the same step reads 1.6 µs. That each PM-timer read is expensive under KVM fits this and was not measured.
- *Four CPUs.* `dev-boot --check --kvm --smp` stops after `[smp] cpu=0 apic=0 state=online`: the second CPU never reports, on either clock (`.tmp/dev-boot/1794881321730218743`, `…1879813707650`). The same boot passes under the emulator. Not investigated; scheduled in §9.

The first real step times, one boot of `65d03fe` on one CPU (`.tmp/dev-boot/1794882147744368233`), mean per step: fill 1.6 µs, commit 17.5 µs, teardown 21 µs, finalize 54 µs, map 161 µs, unmap 241 µs, protect 332 µs, create 367 µs; the longest step 1.25 ms (a commit); the fragmented object's first allocation hold 4 µs.

**The allocator's three forms, timed (2026-11-16).** By the same worker in `lane/m7-count-paths` (HEAD `e9a51dc`, never merged), each form with the free bitmap of part 2 item 1: Rust as on main (bounds-checked), Rust with the bounds checks removed, and C (clang 22.1.8). The three produce the same allocator state after every region on the host (free count and free-block digest).

- *On the host,* twice. The first session (4 GiB and 16 GiB of pages, 15 repetitions, interleaved, pinned) had unchecked Rust faster than C in seven burst workloads by 5 to 18% and C faster in two alternating allocate-and-free workloads by 8 and 30%. The second session, after the workloads moved into a shared function, had unchecked Rust faster than C in ten of eleven; C's time on the half-held pair went from 10.85 to 18.22 ns while both Rust forms moved under 5%. Which change moved it was not measured. A hosted build also differs from the kernel's (SSE on, red zone, small code model). The host figures therefore decide nothing.
- *In the kernel, under KVM.* A boot-time benchmark, built with the kernel's flags (`-C opt-level=3 -C panic=abort --target x86_64-unknown-none`; C with `-O2 -mcmodel=kernel -mno-red-zone -mno-sse… -msoft-float`), runs on the first CPU with interrupts off, through the real allocator, 2^17 operations a region, timed by `lfence; rdtsc` and converted with the boot's calibrated TSC rate. Three boots per form, interleaved, 15 repetitions a boot; ns per operation, median of 45:

| Region | Rust, checked | Rust, unchecked | C |
|---|---|---|---|
| allocate single pages | 24.26 | 12.56 | 23.16 |
| allocate, no split | 20.92 | 9.34 | 19.82 |
| allocate 11-page runs | 30.85 | 21.46 | 28.63 |
| free in allocation order | 16.72 | 15.09 | 18.98 |
| free, no merge | 13.56 | 12.67 | 16.42 |
| free, every free merges | 18.43 | 16.70 | 20.29 |
| free in random order | 25.82 | 23.53 | 27.59 |
| free 11-page runs | 29.88 | 24.50 | 30.26 |
| pair, from the boot state | 35.49 | 28.45 | 34.71 |
| pair, half the pages held | 35.39 | 28.16 | 35.11 |

  Per-boot medians agree within 1.3% in every cell (boots `.tmp/dev-boot/1794882280871191661` to `…3063938862882`; the coordinator computed the table from the serial logs and the worker's agrees). Not accounted for: checked Rust and C both cost about 11 ns more per allocation than unchecked Rust in the kernel, far more than on the host; C is slower than both Rust forms in every free region in the kernel and between them on the host. Neither was investigated.

**The language, by Mike's rule: Rust without the bounds checks.** It is faster than C in every region timed in the kernel's own build, by 15 to 53%, so Rust "beats C" and is picked; no C file enters the kernel. The bounds-checked form on main is replaced: it is the slowest or within 3% of the slowest in every region.

**Part 2 items 1 and 4 as specified for the build (2026-11-16, read at `65d03fe`).** One change to `memory/physical/buddy.rs` and its storage, by an Opus worker, ported from the measured code (`lane/m7-count-paths` `e9a51dc`: the `deepwyrm_buddy_unchecked` variant and the bitmap) without the probes, the variant switch, the C file, the static bitmap and the benchmark.

1. *The free bitmap, with real storage.* `BuddyStorage` gains `free_bits: &'static mut [u64]`, exactly `tags.len().div_ceil(64)` words. The grown layout (`frame_roles/storage.rs`, `grown_layout`) gains its offset and word count after the tags, 8-aligned and inside `bytes`, carved zeroed with the other parts; `accepts_buddy_storage` and `adopt_buddy` check its length. It costs one bit per allocator page (32 KiB per GiB). I7: a page's bit is set exactly while the page is in a free block, and bits past the last page are clear. `seed` sets the bits of every seeded range, `free_run` tests the run's bits (any set is `DoubleFree`, with nothing changed), inserts and then sets them, `take` clears the bits of the run it returns, and `overlaps_free` reads them. `overlaps_free_in` and the tag scan it used are deleted. `check` verifies I7.
2. *The paths without bounds checks.* `range_index`, `position`, `page_at`, `push`, `unlink`, `insert_block`, `insert_range`, `take`, the bit helpers, `allocate_run`, `allocate_run_below` and `free_run` index with `get_unchecked`. There is one copy of each helper, not a checked and an unchecked one; `seed` and `check` use the same helpers.
   - *What makes it sound.* Every index is either a position below `tags.len()`, an order at most `MAX_ORDER`, or a range index below `bases.len()`. Positions come from the lists and tags, which only this module writes (I1 to I7), or from a caller's range that `range_index` has placed inside one initial range. The one fact the module cannot establish itself is that `ranges` is the slice it was seeded with. So `Buddy`'s methods that take `ranges` become `unsafe fn` with that as their stated requirement, and `PhysicalFrameAllocator`, whose `initial` array is written only in its constructors, discharges it at each call with a `SAFETY` comment. `PhysicalFrameAllocator`'s own interface stays safe and unchanged.
   - *What still fails loudly.* `free_run` keeps its real checks: the range lies in one initial range, and its bits are clear. The helpers carry a `debug_assert!` for each precondition, so the host tests (built with debug assertions) check every one on every path they reach; the kernel build has none.
   - *Lints.* Every `unsafe` block has its `SAFETY` comment (the ratchet stays 236 / 86), and the module's `unsafe_code` allowance carries its reason.
3. *Tests (host, behaviour).* The lane's `the_free_bitmap_refuses_every_overlap_with_a_free_block`, shown failing against a check that looks only at the first page; adoption refuses a bitmap of the wrong length; the grown layout holds the bitmap inside its pages for a page count that is not a multiple of 64; a long random sequence of allocations and frees, with ceilings, calls `check` (so I7) after every operation; the existing 1,512 pass unchanged except where they build a `BuddyStorage`.
4. *Checks and measurement.* fmt, clippy, kernel-check, the host tests, and the plain, `--smp` and `--icount` boots. Then time: three `dev-boot --check --kvm` boots of `65d03fe` and three of the candidate, interleaved, comparing the step means of finalize, commit and create and the guest's lines, in nanoseconds. The change is kept if no step is slower beyond the boots' own spread; what it gains is reported as measured.
5. *Review.* The coordinator reviews the diff and does the security review: this removes bounds checks from the frame allocator, so an invariant broken elsewhere would become a wild write where it is a panic today. Each unchecked access is checked against the invariant its comment names.

**Part 2 items 1 and 4 as built and timed (2026-11-16).** Deepwyrm `5eebd74` merges `ab78d3b` (the free bitmap with carved storage) and `8b73d2d` (the paths without bounds checks), by an Opus worker (Claude Opus 5.5) from the specification above; the coordinator reviewed every unchecked access against its invariant and found no defect, and re-ran on `8b73d2d` fmt, clippy (236 / 86), kernel-check, 1,515 host tests and the plain, `--smp` and `--icount` boots.

- *Beyond the specification, and kept:* `seed` is `unsafe` too and now really checks that each boot free range lies inside one initial range (a panic at boot otherwise); `free_run` also requires a non-empty, aligned range, which `validate_candidate` checks before every call (a reversed range would otherwise reach unchecked indexing).
- *Not done:* Miri was not run; the unchecked accesses are exercised through the host tests' debug assertions only.
- *Timed under KVM,* one CPU, 12 boots each of `189caa2` (the code of `65d03fe`) and `8b73d2d`, interleaved; 11 of each passed their check (the two failures are the row added to §9 today, one on each tree). Medians, with the range over the boots:

| Measure | Before | After | Change |
|---|---|---|---|
| finalize step | 53.4 µs (53.2–53.4) | 47.9 µs (47.9–48.1) | −10.1% |
| close, fragmented 448 MiB | 183 µs (181–189) | 37 µs (36–38) | −80% |
| close, unfragmented 448 MiB | 29 µs (28–36) | 26 µs (25–26) | −10% |
| release step | 200 ns (198–202) | 189 ns (185–194) | −5.5% |
| fill step | 1.59 µs (1.58–1.61) | 1.56 µs (1.55–1.57) | −1.8% |
| commit step | 17.8 µs (17.6–18.3) | 18.0 µs (17.6–18.3) | +0.8%, same range |
| map, unmap, protect steps | 167, 242, 369 µs | 166, 242, 368 µs | within 0.6% |
| create step | 345 µs (340–353) | 355 µs (342–368) | +2.9%, ranges overlap |
| create of the three timed objects | 25.3, 27.1, 28.0 ms | 24.3, 27.1, 27.8 ms | −3.8%, +0.2%, −0.6% |

  The create step mean is taken over every create in a boot, most of them the churn probe's, whose number varies from boot to boot (443 to 596 steps); the three creates the guest times itself did not move. Whether any create step is slower was not established, and the cause of the higher mean was not measured. Why the fragmented close gains so much more than the finalize step was not looked at either.
- *The earlier estimate* ("the language moves a finalize step by about 1%") was about Rust against C with the bitmap in both; the 10% here is the bitmap and the unchecked paths together against main.

**Not built.** Item 3 (narrow slot writers) exists since §12.6.

**Item 5: the two index changes, approved and specified (2026-11-16, read at `d5fa047`).** Mike: "Approve the two index proposals, time them under KVM". Two commits in one lane, by an Opus worker, so each is timed by itself.

*What the code does today.* `resolve_at` (`frame_roles/chain.rs`) is called for one page at a time by the journal (`authorize_leaf` and its check when the leaf is staged), the publisher (`page_descriptor`), the DMA adapter and the boot write, each keeping a `BackingCursor` across pages. For a chain the cursor makes a page cost a check of the run it names. For an index root the cursor is ignored: `index_resolve` calls `index_walk`, which checks the root and then, for each level, reads an entry and checks the slot it names. `release_index_step` (`frame_roles/index.rs`) calls `index_walk` once for every entry it visits.

*5a. A place in the index for the cursor.*

1. `BackingCursor` gains the leaf it last used (`leaf`, an identity, and `leaf_first`, the first object page the leaf covers), empty at `new`. `run` and `run_page` keep their meaning: under an index root they name the run (eager) or the committed page (on demand) last resolved and the object page it starts at, or the head when there is none. The cursor still holds no borrow and grants nothing.
2. Under an index root `resolve_at` first takes the root as now (`index_root(head, RootUse::Live)`, the page below `root.pages`), then tries, in order:
   - *the same run:* if the cursor names a run, its slot is live, it is an `ObjectPage` whose owner is the head and whose place is `run_page`, and the page lies in `[run_page, run_page + its pages)`, the answer is that run at that offset. No node is read.
   - *the same leaf:* else, if the root has more than one level, the cursor names a leaf, the page lies in its 512 pages, and its slot is live and is an `IndexNode` whose owner is the head and whose place is `node_place(leaf_first, 0)`, one entry is read from it. A zero entry under an on-demand root is `Absent`. A non-zero entry is checked with `index_entry` exactly as the walk's last level does, and the cursor's run becomes it.
   - *the walk:* else, or when any check above fails (a stale place is never an error by itself), `index_walk` as now, and the cursor takes the leaf and the run it found. `IndexStep` carries the identity of a node below the root so the walk can hand the leaf's back.
3. *Why a place grants nothing.* Each use checks the slot the place names by identity (slot and generation), its role, its owner and its place. Under a root that `RootUse::Live` takes, the slots owned by a root are exactly the nodes and frames its tree reaches, each at its place: `check_indexes` counts both and `index_count` checks each entry, an eager root's runs gapless and in order. A root being built, not yet zeroed or being freed is refused before any place is tried, as it is today. A freed frame's identity is dead, so a decommitted page falls back to the walk and is `Absent`.
4. *Tests (host, behaviour).* For an on-demand root of one, two and three levels and an eager root whose runs cross leaves: every page resolved in order, in reverse and in a fixed pseudo-random order with one cursor gives the run and address a fresh cursor gives. A page decommitted after the cursor resolved it is `Absent`; committed again it resolves to the new frame; a frame whose slot another backing has reused is not returned. A cursor whose head is one backing and whose leaf and run name another backing's (built through a test-only constructor) resolves the first backing's page. A cursor that holds a place in an eager root is refused once a release step has begun, and one in a root being built or not yet zeroed is refused. With a counting `IndexMemory`: the pages of one eager run after its first are resolved with no read, and consecutive pages of one leaf of a two-level on-demand root with one read each.

*5b. A release step walks once for a leaf.*

1. `release_index_step` walks to the cursor's leaf once and then handles the leaf's entries from the cursor directly, reading each and checking it with `index_entry` as the walk's last level does, until the leaf ends or the budget is spent. The three eager cases and the on-demand cases are as now, as is the freeing of emptied nodes upward when the cursor reaches a node's end, done from the steps of that one walk. It then walks again for the next leaf.
2. *Nothing observable changes:* for every cursor and budget the step returns the same cursor, pages freed and entries visited as today, and leaves the same state. A step may still visit up to `INDEX_MAX_LEVELS - 1` entries past its budget.
3. *Tests (host, behaviour).* Every existing release-step test passes unchanged. New: for an on-demand root sparse and dense over three leaves, an eager root with runs that cross leaves, end with a leaf and end inside one, and a root that is its own leaf, and for a spread of budgets, one step of budget `b` from a cursor gives the same cursor, freed and visited, and the same state by the invariant check, as steps of budget 1 repeated until they have visited at least `b`. With a counting `IndexMemory`, releasing a full leaf of an on-demand root in one step reads the root's entry for that leaf a bounded number of times, not once per page.

*Checks and measurement.* fmt, clippy (236 / 86), kernel-check, the host tests, and the plain, `--smp` and `--icount` boots. Then time under KVM on one CPU, interleaved, four boots each of the lane's base, 5a, and 5a with 5b: the guest's map, protect, unmap and close lines for the fragmented and unfragmented objects and the step means, in real time. Each change is kept if nothing is slower beyond the boots' own spread; what it gains is reported as measured.

*Review.* The coordinator reviews both and does the security review of 5a: it changes how the frames a mapping, a DMA mapping and a boot write name are found, so each fast path is checked against item 3.

*Not in this change.* `decommit_on_demand_range` walks once for each entry too, as the release step did; it is the same change and is not built until asked for.

**Item 5 as built and timed (2026-11-17).** Deepwyrm `2fd831d` merges `9a1f928` (5a) and `5dae6e5` (5b), by an Opus worker (Claude Opus 5.5) from the specification above. The coordinator reviewed both diffs, with the security review of 5a against item 3, and found no defect; it re-ran on `5dae6e5` fmt, clippy (236 / 86), kernel-check, 1,521 host tests and the plain, `--smp` and `--icount` boots, and on the merged tree the four checks (1,524 tests), an `--smp` boot and four `--kvm` boots.

- *Timed under KVM,* one CPU, six interleaved rounds of `189caa2` (main before the allocator build), `9a1f928` and `5dae6e5`; 6, 6 and 5 boots passed their check (the failure is the §9 row of 2026-11-16). Medians, with the range over the boots:

| Measure | Base | 5a | 5a and 5b |
|---|---|---|---|
| finalize step | 53.3 µs (53.3–53.4) | 39.9 µs (39.8–39.9) | 27.2 µs (27.1–27.2) |
| protect step | 368 µs (366–371) | 327 µs (325–329) | 328 µs (325–329) |
| unmap step | 242 µs (241–243) | 225 µs (224–226) | 226 µs (217–226) |
| map step | 167 µs (164–174) | 156 µs (154–161) | 158 µs (155–167) |
| commit step | 17.9 µs (17.6–18.1) | 16.7 µs (16.6–16.8) | 16.9 µs (16.6–17.6) |
| fill step | 1.58 µs (1.58–1.61) | 1.57 µs (1.56–1.59) | 1.53 µs (1.52–1.55) |
| fragmented 448 MiB: map | 97.2 ms (96.9–98.9) | 79.2 ms (78.7–80.4) | 80.7 ms (78.9–82.5) |
| fragmented 448 MiB: protect | 102.7 ms (102.5–103.5) | 78.5 ms (78.4–79.8) | 78.7 ms (76.8–79.0) |
| fragmented 448 MiB: unmap | 79.7 ms (79.4–82.2) | 69.3 ms (68.2–70.8) | 70.2 ms (60.6–70.3) |
| fragmented 448 MiB: close | 183 µs (181–195) | 144 µs (143–164) | 112 µs (111–121) |

  The unfragmented and the eager 256 MiB objects, which are chains, and the create, teardown and release steps are within about 1%. The number of finalize steps differs from boot to boot with the churn probe (8,792 to 12,132 here), so the step mean is over a varying mix; the time all finalize steps of a boot take together was about 500 ms on the base, 410 ms with 5a and 290 to 330 ms with both.
- *With the allocator build (the merged tree).* Two interleaved rounds of `5eebd74` and `2fd831d`, and two more boots of `2fd831d`: the finalize step is 48.0 µs before the merge and 22.0 µs after it (all finalize steps of a boot together: about 437 ms, then 236 to 275 ms); protect 351 to 365 µs, then 317 to 328 µs; unmap 238 µs, then 217 µs; the fragmented object's map 98 ms, then 79 ms.
- *The close of the fragmented object reads 62 µs slower in the merged tree; tracked, and accepted by Mike on 2026-11-17 ("Accepted").* It takes 98 to 100 µs in all four boots of `2fd831d` against 36 and 37 µs in the two of `5eebd74`; the unfragmented close is 26 µs in both. What a throwaway probe (lane `m7-close-probe`, by an Opus worker, never merged; 36 KVM boots) showed:
  - The close queues the object and runs one finalize step in the same hold, so the guest's close time is that one step and the call around it.
  - The object is laid out in one of two ways, the same in every boot of a build. In the builds that read 36 to 37 µs its first step frees about 500 pages of small runs (4.0 µs); in `2fd831d` and the first probe build on it the object begins with a run of 32,768 pages, which the first step frees (11.5 µs).
  - With the same layout the two trees are the same: from the close's entry to the thread's next entry into the kernel takes about 23 µs in 2 boots of the tree before the merge and 22 of the tree after it, and every part of the hold reads the same. All 66 finalize steps of the object take 1.02 to 1.05 ms before the merge and 0.51 to 0.57 ms after it.
  - Under `--icount` the close does the same work in both trees (118 and 115 units).
  - *Not found:* where the other 54 µs of the long-run layout's close goes (the step is 7.5 µs of the 62), since that layout never came up with the hold's parts timed; and what picks the layout. It is not the kernel's footprint alone: 18 builds padded by 0 to 64 pages all gave the small-run layout. By reading, an eager object's runs are free blocks in list order (`allocate_run` takes the head of the smallest sufficient order), and neighbouring blocks make one run only when they come in rising address order; that this is what differs was not shown.
  - *What follows for measuring:* the fragmented object's `close-us` is one finalize step on whatever shape the object got, and does not compare builds. The time all of the object's finalize steps take does.
- *A host effect on create times, found while timing.* From 23:01 on 2026-11-16 every KVM boot showed one create step of 30 to 90 ms (0.84 to 1.17 ms in the 39 passing boots before it) and a fragmented create of 230 to 550 ms (about 27 ms before). It is not the index changes: `189caa2` and `5eebd74` booted on 2026-11-17 show the same (create steps of 31 to 42 ms, fragmented creates of 330 to 422 ms). In those boots the host had about 2.5 GiB free of 62 with 49 GiB in its page cache, and its `allocstall_movable` and `compact_stall` counters rose by 75 to 140 and 60 to 150 during each boot; `compact_stall` stood at 5 before the first long step. Map, protect, unmap, close and the finalize step read as before in the same boots. The timing script (`.tmp/coord/time-kvm.sh`) now prints the host's free memory and those counters around each boot; a create time from a boot in which they rise is not a measurement of the kernel.
- *The twelve further boots* of `5dae6e5` that were to show whether the long create step recurs ran in 16 minutes (11 passed; the failure is the same §9 row) and all fell after 23:01, so they show the host effect and nothing about the change.

**Item 5, the decommit path, as built and timed (2026-11-17).** Mike, asked whether to make `decommit_on_demand_range` walk once for a leaf too: "test the decommit_on_demand_range before we see about ripping it out (unless it's redundant, then rip it out)", then, with the measurement, "Build it".

- *Not redundant.* It has one caller, `release_unmapped_step_within`, and is the only way the pages of a live on-demand object are freed when part of it is unmapped: the path a large `free` takes through the SDK.
- *What it cost.* The step report could not say: a release step that runs inside an unmap step is counted in that step. A throwaway probe around the release step (lane `m7-decommit-probe`, by an Opus worker, never merged) gave, in three KVM boots of `815f2a3`, 148 release steps a boot, each freeing 512 pages in 26.1 µs (51 ns a page), 3.87 ms a boot.
- *The change.* Deepwyrm `702f176` merges `bd77633`, by an Opus worker (Claude Opus 5.5): the function walks to the cursor's entry once and, at a leaf, reads the leaf's following entries directly, each checked with `index_entry` as the walk's last level checks it, until the leaf or the range ends or the budget is spent. Nodes stay and nothing observable changes. Six host tests: one call of budget `b` against calls of budget 1 for one, two and three levels over many ranges and budgets, the reads of a leaf's parent entry, and a decommit across leaves.
- *Review and checks.* The coordinator reviewed the diff with its security review (a frame is freed only after its entry is checked for identity, owner and place; the loop stops where the old one did) and found no defect; on `bd77633`, whose tree is the merge's: fmt, clippy (236 / 86), kernel-check, 1,530 host tests, and the plain, `--smp` and `--icount` boots.
- *Timed under KVM,* one CPU, four interleaved boots each of `815f2a3` and `bd77633` with the probe: a release step of 512 pages takes 26.1 to 26.3 µs before and 22.2 to 22.4 µs after (51.1 and 43.6 ns a page), and a boot's 148 steps 3.87 ms before and 3.30 ms after.

### 12.13 M7 as built: the final boots and the stage's state (2026-11-17)

**The stage.** M7's four steps (§12.1) are built at the development tier, each with its record: the buddy allocator (§12.2); the smaller role slot (§12.3, §12.6) and the role table in pieces mapped at one range (§12.9); the index for fragmented eager backings and a fragmented guest in the check (§12.10); a fragmented backing allocated and cancelled in steps (§12.11); and step 4 (§12.12): node access, the free bitmap, the allocator's paths without bounds checks, and one walk for a leaf in lookups, release steps and decommits. Page migration is not built, by Mike's decision; §9 holds what reopens it. The BSP's timer re-arm fault found on the way is fixed (§12.7).

**The final triple.** Deepwyrm `702f176` (code; the checkout is at this record's commit after it), Wyrmroot `da9115b`, SDK `56eb579`. Wyrmroot keeps its pin of Deepwyrm `23972de`: `abi/` and `crates/` are unchanged since it (`git diff 23972de 702f176 -- abi crates` is empty), and the pin's ABI fingerprint is the one the kernel reports.

**Final boots (development tier, by the coordinator, 2026-11-17).** `dev-boot --check --sdk` on the triple, one at a time, host load 0.5 to 1.6 on 16 cores: once on one CPU, 20 times with `--smp`, once with `--icount`, and 8 times with `--kvm` (`.tmp/dev-boot/1794929436294431061` to `…1794932363549411524`). All 30 passed; no kernel panic in any serial log.

| | One CPU and 20 `--smp` (QEMU TCG, not hardware times) | 8 `--kvm` (one CPU, real time) |
|---|---|---|
| Boots passing | 21 of 21 | 8 of 8 |
| Longest step | 24 to 32 ms (commit or fill; the same on the trees before step 4's last merges) | 1.14 to 1.18 ms (commit) |
| Teardown owed, longest stretch | 0.04 to 0.26 s | 0.09 to 0.10 s |
| Finalization owed, longest stretch | 0.16 to 1.34 s | 0.10 s |
| Longest finalize gap | 3.5 to 7.8 ms | 5.1 ms |

Under KVM, medians of the 8 boots with their ranges: step means map 163 µs (153 to 167), unmap 228 µs (227 to 230), protect 334 µs (333 to 337), commit 17.0 µs (16.5 to 17.4), create 354 µs (337 to 373), teardown 20.4 µs, finalize 21.9 µs (21.8 to 22.0), fill 1.51 µs. The 448 MiB eager object in one run: create 26.6 ms, map 82.6 ms, protect 79.7 ms, unmap 62.7 ms, close 26 µs. The same object in 10,276 runs: create 27.4 ms, map 80.6 ms, protect 80.4 ms, unmap 71.7 ms, close 35 µs. The fragmented object's figures depend on the shape it gets, which differs from build to build (§12.12): its unmap was 62 ms at `2fd831d`, where it began with a long run, and 70 to 72 ms on the trees either side of the decommit change. Under `--icount` a finalize step is 277 thousand instructions (635 thousand before M7, §9) and a commit step 52.6 thousand.

**What M7 leaves, each with its stage in §9.** The commit step's 1,600 to 2,000 instructions over the kernel before the index: M8. Under KVM the second CPU never starts, and a KVM boot has lost the last line of `hello on-demand`: M8's entry. Where 54 µs of the close of an object that begins with a long run goes, and what picks an object's shape: accepted by Mike (§12.12). Compaction: not scheduled, with its three reopening conditions.

**Tooling.** M7 added nothing that closes with it: its probes are part of `dev-boot --check`, and `--icount` and `--kvm` are standing modes of `dev-boot`. The benchmark and probe lanes were throwaway and are not in any tree.

**The host.** On 2026-11-17 the disk images and product folders of 1,113 boot directories under `.tmp/dev-boot` were deleted on Mike's word (184 GiB; their serial logs stay, and the 35 directories this plan cites are whole). They had filled the host's page cache: with them gone the host has 40 GiB free, its reclaim and compaction counters did not move across the boots above, and create times read as before 23:01 on 2026-11-16 (§12.12).

**Lanes.** Two throwaway probe lanes remain until Mike says to delete them, each holding the release-step probe that is in no tree: `lane/m7-decommit-probe` (`e089fae`) and `lane/m7-decommit-time` (`33f216a`, on `bd77633`). `worktree-lanes.py audit` also names the unregistered directory `.worktrees/deepwyrm/.tmp`, which predates M7. Nothing of M7 since `8d04ed8` is pushed at the time of this record; it was pushed the same day (see Status).

## 13. M8: lock scope and accounting (started 2026-11-17; design approved by Mike 2026-11-17; closed by Mike 2026-11-19, §13.21)

Mike, 2026-11-17: after M7's close and push, design M8, starting with the two KVM findings of §9. The coordinator reads and designs; an Opus worker builds each step from a finished specification; the coordinator reviews (the security review included) and boots.

M8 as §2 has it: per-group usage counters instead of the linear registry scan, and a first touch that does not serialise every CPU on the global T, with the items §9 carries to it. Its times are real times under KVM (`dev-boot --kvm`), on one CPU and on four.

### 13.1 What the code does today (read at Deepwyrm `e3ed553`)

- *T.* The runtime authority lock (`arch/x86_64/mm/activation/runtime_authority.rs`) is one ticket spin lock, taken with interrupts off. It guards the object registry, the memory objects and their leases, tasks, address spaces and regions, the cleanup queues and the per-CPU scheduling facts. P, the paging lock, is taken beneath it and guards the page tables, the frame-role manager and the physical allocator, which have no lock of their own. The order is T, then P, then the shootdown lock.
- *A first touch.* A user page fault on an on-demand page runs `serve_user_page_fault` (`primordial.rs`) in one hold of T, with P taken inside it: it finds the mapping, checks the access, asks what the page and its tables cost, admits that against the quota, takes and zeroes the frame and any index nodes, takes and zeroes any page tables, writes the leaf and records the charge. §8.4 gives the reason for one hold: the admission must see the registry the commit then charges. The wrapper around it takes T at least twice (once to synchronise the scheduler's view, once to serve), and the return to user mode takes it at least twice more. A syscall's fill-in of user buffers serves each on-demand page the same way, and `memory_object_commit` admits and zeroes up to 2 MiB a step under T and P. By contrast `memory_object_create` zeroes an eager object under P alone.
- *Admission.* `admit_charged_pages_together` asks, for each limited group in the object's charge tag and in the process's (up to four each), `ObjectRegistry::charged_pages(group)`, which sums the page weights of every registry slot whose tag names the group and then every reservation: 640 slots and 64 reservations in production, on every fault and on every page of a fill-in. `task/quota.rs` says why usage is derived and not kept: "a finalized object stops counting the moment its slot is released, with no separate release path to get wrong".
- *No frames per CPU.* There is no per-CPU cache of frames; every frame comes from the one buddy allocator under P.
- *Tests.* The fault gate's predicate, the publisher's touched leaf, the index's commit and the admission functions have host tests. The handler that joins them, the fill-in and the commit step are in `primordial.rs`, which is built for the target only, and are exercised by the guest probes alone (§9).
- *None of this is timed.* The step report times stepped calls; a fault is not one, and nothing reports how long a CPU waits for T.

### 13.2 Entry: the two KVM findings (2026-11-17)

Both rows of §9 scheduled at M8's entry are fixed, and fixing the first uncovered two more.

- *The second CPU never started under KVM: fixed.* Deepwyrm `3d010db` merges `692a363`, by an Opus worker. The cause, found by the coordinator with a debugger on the KVM guest: the AP runs the trampoline through protected mode, turns on PAE, long mode, paging and CR0.WP, and at the far jump into 64-bit code the CPU must set the accessed bit of the code descriptor in the trampoline's GDT. The GDT is in the trampoline page, whose identity mapping is present and executable and not writable, so the write page-faults, and with no IDT the machine resets; under `-no-reboot` QEMU then exits. QEMU's emulator does not make that write on a far jump, which is why only KVM showed it. Setting the bit by hand at the jump let all four CPUs start. The fix sets the accessed bit in the template's three descriptors; a test assembles the real trampoline and requires every descriptor present and accessed (it fails on the old one). The worker's survey of the kernel's other descriptor tables found them in writable memory when loaded, the TSS's busy bit included. Checked by the coordinator on `692a363`: fmt, clippy (236 / 86), kernel-check, 1,531 host tests, and the plain, `--smp` and `--icount` boots.
- *The harness did not see QEMU exit.* The reset made QEMU exit a second into the boot; `dev-boot` waited three minutes for a prompt, then could record nothing because the monitor was gone, and QEMU's stderr went to null. Wyrmroot `4c2baf6` merges `bd3d0b3`, by an Opus worker: every wait of a check boot fails at once when QEMU has exited and gives its status; QEMU's stderr is kept as `com1.qemu-stderr.log` and its tail joins a failure's message; a failure says when CPU state could not be recorded. Checked by the coordinator: fmt, clippy, 97 + 5 `xtask` tests, and a four-CPU KVM boot of the unfixed kernel, which failed in 32 seconds with `QEMU exited (status 0) while waiting for the wyrmsh prompt on COM2`.
- *The lost last line of `hello on-demand`: fixed by reading.* Wyrmroot `91cbb30` merges `fceef93`, by an Opus worker. The probe wrote its lines with the stream's non-waiting `write` and ignored the result; a job's output queue is two records deep, so when the shell had not yet read `hello from native stdout`, the budget line was the second queued and `on-demand ok` was refused and dropped, and the job still returned 0. That is what all four failed boots show. The probe's writer now uses `write_wait`. A host test puts the third line against a full queue and sees it arrive after one wait; it fails on the old writer. The loss was not reproduced on demand (none in 66 KVM boots of 2026-11-17, before or after the fix). Checked by the coordinator: fmt, clippy, 1,254 unit tests on `fceef93` and 1,259 on the merge.
- *The merged pair* (Deepwyrm `3d010db`, Wyrmroot `91cbb30`, SDK `56eb579`) passes `dev-boot --check --sdk` plain, with `--smp`, and three times with `--kvm`.
- *Four CPUs under KVM now start and do not yet pass the check: 0 of 11 boots* (three on the lanes, eight on the merged pair). Two new findings, both in §9 and both step 0's:
  - *Kernel records are dropped when two CPUs log at once* (7 of the 11: the check then misses `smep and smap on`). `debug::OutputGuard::acquire` refuses a second writer at once ("A concurrent or recursive writer returns immediately rather than spinning"), and every caller ignores the refusal. An AP publishes that it is parked and then prints its `parked` line; the BSP, released by the publication, prints four records in that window and loses them all (`.tmp/dev-boot/1794934399248294632/com1.log`). Any record, the step report's included, can be lost this way on more than one CPU.
  - *A churn job ends with status 2* (4 of the 11: three as "`hello churn-commit` never reached its loop", one as a job that should run until ended having exited with application status 2). The churn probes return 2 when any call fails and, being spawned without streams, cannot say which. Not diagnosed.

### 13.3 Steps

Each step is designed here before it is built and approved by Mike; steps 2 and 3 are designed from step 1's numbers.

0. **Four CPUs under KVM pass the check.** Entry, above: M8 does not measure until `dev-boot --check --kvm --smp` passes every time. Its parts are specified in §13.4.
1. **Measure a first touch** (§13.5): a guest probe and kernel report lines, on one CPU and with four jobs on four CPUs, in real time. Nothing is changed in this step. Built and measured: §13.11.
2. **Usage that is not a scan** (§13.6, outline): designed in full once step 1 shows what admission costs. The design: §13.12. Built: §13.15.
3. **A first touch outside the global lock** (§13.7, outline): designed in full from step 1's split of a fault's time and of the wait for T. The design, which starts with what a fault does not need: §13.13. Parts a to d built: §13.15; part e's design: §13.16; part e built: §13.17; what the paging lock then holds, part f1 and the step's close: §13.18.
4. **The carried items** (§13.8), each built with the step it belongs to or by itself.

### 13.4 Step 0: four CPUs under KVM pass the check

Built before any measurement. Items 1, 3 and 4 are specified here; item 2 is a diagnosis whose fix is specified when its cause is known.

1. *Records are not dropped under contention* (Deepwyrm). `debug::OutputGuard` records its holder: the word that is `false` today holds 0 when free and otherwise the writer's initial APIC ID plus one, read with `cpuid` leaf 1 (it needs no per-CPU state, so it works from the first record of an AP). `acquire`: free, take it; held by this CPU, refuse at once as today (a record inside a record, as when a fault interrupts one); held by another CPU, spin with `pause` and retry, up to a bound of iterations sized to outlast one whole record at the UART's pace, then refuse. A refusal after the bound adds one to a dropped-records counter. The panic path's records, after the bound, take the guard by force: a CPU stopped in the middle of a record must not silence the panic. The step report gains `records-dropped=`. Host tests of the guard on a model: a second CPU's record waits and is then written whole after the first; a record inside a record on one CPU is refused at once; a holder that never releases is outwaited to the bound and counted; the panic path takes the guard after the bound.
2. *The churn job's status 2.* First make it say what failed: a probe that returns 2 today returns a status that carries which call failed and the kernel's status for it (the job's application status is 32 bits and a spawned job has no streams), and the check's "never reached its loop" and "was not still running" messages print the job's result. Then boot `--kvm --smp` until one fails, read it, and find the cause in the kernel or in the probe's assumptions; the fix is designed then. If the status is the quota's refusal while the job's own closes are still owed, that is the case §13.5's probe handles by waiting, and the churn probes get the same wait.
3. *A silent halt names its site* (Deepwyrm; the row of §9 on `arch/x86_64/syscall/live.rs`). Its `halt_forever` has 102 call sites and logs nothing. It becomes `#[track_caller]` and writes one record with the caller's line before `cli; hlt`, as `time/live.rs` does since §12.7; no call site changes.
4. *The check requires no dropped record* (Wyrmroot): `records-dropped=0` in the step report of every check boot.

*Step 0 is done when* `dev-boot --check --sdk --kvm --smp` passes 20 boots of 20 and `--kvm` 10 of 10, with the plain, `--smp` and `--icount` boots, on the final pair.

### 13.5 Step 1: measure a first touch

Two parts, built together; neither changes what the kernel does.

*Kernel: report lines.* The step report gains, per boot:
1. *Faults served:* for `serve_user_page_fault` reached from the fault gate (not from a fill-in), the count, the total and the longest time of the whole handler from the gate's entry to its return, and the total time of each part: synchronising and taking T (the wrapper before the serve), the lookup (mapping, access, costs), the admission, the commit (frames taken and zeroed, index nodes included), the tables (candidates taken and zeroed, the leaf written, the charge recorded), and the return path's holds. One line: `faults count= total-us= longest-us= sync-us= lookup-us= admit-us= commit-us= tables-us= return-us=`.
2. *The wait for T:* in `RuntimeAuthorityHandle::lock`, the time from taking a ticket to being served, and the time held; per CPU, by the drain source in force (`DrainSource`): acquisitions, total and longest wait, total and longest hold. One line per CPU: `t-lock cpu= source= count= wait-us= wait-longest-us= held-us= held-longest-us=`. The stamps are `step_report::now()`; what two clock reads cost per acquisition is measured by booting with and without the lines (the lines are compiled in only when the step report is) and is reported with the numbers.
3. *Admission's scans:* the count of `charged_pages` calls and the slots they visited, in total, so a scan's time can be read as admission time over scans.

*Guest: `hello touch-loop <MiB> <rounds>`.* In each round it creates an on-demand object of that size, maps it, writes one word to every page (every write is a first touch), unmaps it and closes it, timing the touch pass with the monotonic clock. It keeps the rounds' touch times in a fixed array and, at the end, prints the least, the median and the greatest in nanoseconds a page: `touch-loop size-mib= rounds= touch-ns-per-page-min= -median= -max=`. A refused create or commit at the quota is waited out and retried (the job's own closes are freed in owed steps), and counted; any other failure ends the job with the status of §13.4 item 3.

*Check.* After the memory probes: `run bin/hello touch-loop 64 20` alone; then, under `--smp`, four `spawn`ed at once, each with rounds enough to overlap (the check waits for all four and reads each one's line from its output). It prints the five lines and requires only that each job ended normally. Under `--kvm` the numbers are the measurement: nanoseconds a first touch with one job, the same with four at once, and from the kernel's lines where a fault's time goes and how long CPUs waited for T.

*Decided from it:* whether admission is a share of a first touch worth removing (step 2), and whether the wait for T or the work under it is what four jobs pay (step 3). Each later change is kept by the rule of §12: it is faster by measured time, or it is not built.

### 13.6 Step 2: usage that is not a scan (outline)

The candidate, to be specified after step 1: each TaskGroup record keeps its MEMORY_PAGES usage, raised and lowered wherever a slot's page weight or a reservation changes for a tag that names it (`set_charge_pages`, `lower_finalizing_charge_pages`, the reservations, a slot's release), so an admission reads up to four numbers. What the design must settle: every place a weight changes (the survey found them in `object/mod.rs`, `syscall/adapters.rs`, `memory/object/release.rs` and `memory/object/owed.rs`); a group that dies while tags still name it; the object-count classes, which are scanned at creation and not on a touch, and may stay scans; and a check that recomputes every group's usage by the scan and compares, run by the host tests after every operation and in the kernel's invariant check, since the present design derives usage precisely so that no release path can be wrong.

### 13.7 Step 3: a first touch outside the global lock (outline)

The candidates, to be chosen and specified after step 1:
- *Zero outside T.* The frame is taken under P, zeroed with neither lock held, and committed in a second hold that re-checks the mapping and the admission; a commit that finds the page already there gives its frame back.
- *Frames ready per CPU.* Each CPU keeps a few zeroed frames, refilled outside the fault, so a fault takes one without the allocator.
- *A narrower lock for a fault.* A fault needs the mapping (regions), the thread's process (tasks), the charge (registry) and P. Which of those T must still cover, and whether a lock per address space can carry the rest, depends on what step 1 shows the hold costs against the wait.
- *Fewer holds per fault.* The wrapper and the return path take T at least four times for one fault; the count is part of step 1's `sync-us` and `return-us`.

Whichever is built keeps §8.4's rule (what is admitted is what is charged) and gets the host tests the handler lacks (§13.8).

### 13.8 The carried items

| Item (§9) | With |
|---|---|
| The fault gate, fill-in and commit step have no host tests | The gate: **built** with step 3 part c (§13.15): its decisions are a function tested on the host. The fill-in and the commit step: **built** with step 3 part e4 (§13.17) |
| The commit step's 1,600 to 2,000 instructions over the kernel before the index | **Closed** (§13.11): a step's 13.8 µs is 11.5 µs of taking and zeroing 512 frames and 1.9 µs of admission scans, which step 2 removes |
| The role table reached in 2 MiB pages: its cost on a real TLB | **Closed as not shown** (§13.11): the parts of a first touch that read the role table are 107 to 471 ns each |
| An owed backing holds a reservation slot; a job can hold all 64 | **Built** (§13.19 item 1): a create that finds no slot free while an owed backing holds one waits on the owed steps. The bound for each TaskGroup was not built, for the reason given there |
| `halt_forever` in `arch/x86_64/syscall/live.rs` logs nothing (102 sites) | Step 0, item 3: built (§13.10) |
| A closed object counts against its group's limits until its finalization is done (§13.10) | **Closed**: step 2 part b, built (§13.15) |
| A group at its limit waits out any dead job's owed teardown before it is refused (§13.15) | **Accepted by Mike** (2026-11-19; §13.20) |
| The kernel does not compile for the target with `test-support` (§13.10). The guest selector builds `atomic-wait-wake` and `ipc-blocking-smoke` fail on the same call, so part e3's edits to the F9 and F12 test-support runtimes are not compiled by any check (§13.17) | **Deleted, with its tooling** (Mike, 2026-11-19): built and merged (§13.20, Deepwyrm `5288dba`) |
| Consecutive deferrals of the BSP's timer arm | **Closed by Mike** (2026-11-19; §13.20): `deferred=0` in 24 four-CPU KVM boots |
| One boot whose finalization stayed owed for 2.9 s | **Closed by Mike** (2026-11-19; §13.20): 34 to 494 ms in the same 24 boots |
| `dev-boot --check --smp` without `--kvm` and without `--icount` fails on a loaded host, before and after part e3 (§13.17) | **Closed by Mike** (2026-11-18; §13.19 item 2): decoded, nothing built. Four CPUs are checked with `--kvm --smp` and `--smp --icount` |
| Three jobs at once wait for P (§13.17) | Stage M8b (§2), after M8 and before M9 (Mike, 2026-11-18; §13.18) |

### 13.9 Decisions this asks of Mike

1. Approve step 0 as specified (§13.4).
2. Approve step 1, the measurement (§13.5).
3. Steps 2 and 3 come back as full designs after step 1's numbers; approve that order, or name one to build first without them.
4. Approve where §13.8 puts each carried item.

**Mike, 2026-11-17: "1. Approved"** (to the question whether he approved these four), and "2. Delete them" for the two decommit probe lanes of §12.13, which are deleted (`lane/m7-decommit-probe`, `lane/m7-decommit-time`).

### 13.10 Step 0 as built (2026-11-17)

Built by two Opus workers from §13.4 and the coordinator's briefs, reviewed by the coordinator (the security review included), merged as Deepwyrm `ed72f34` and Wyrmroot `dfa8367`; the SDK stays `56eb579`.

*Item 1, records are not dropped* (Deepwyrm `ad9eaac`). `debug/output_gate.rs` holds the gate: a word that is 0 or the writer's initial APIC ID plus one, and a count of refusals. A writer that finds another CPU's record waits and then writes its own whole; a record inside a record on one CPU is refused at once; each refusal is counted, and the step report's last line is `records-dropped=<n>`. The panic record is never refused: after the bound, or at once on its own CPU, it takes the gate by force and is not counted. Where the build differs from §13.4:
- *The bound is time, not iterations:* 2^29 TSC ticks (about 0.11 s on this host), with 2^25 iterations as a backstop for a TSC that does not advance. A `pause` costs from a few cycles to microseconds by CPU and by emulator, so an iteration count could not be sized against a record's time; the coordinator set this in the brief.
- *One counter for both refusals:* the record inside a record is counted with the outwaited one, since either is a dropped record and the check requires none.
- *A hold releases by compare-exchange from its own identity.* A panic that took the gate from a stalled CPU frees it when its record is written, and the stalled CPU, if it resumes, does not free a gate another has taken since. A panic inside its own CPU's record frees the gate too: the panic path halts, so the interrupted record never resumes.
- *`time/live.rs`'s `halt_forever`* made 64 tries at a busy gate; it is one call now.
- *`dispatch_bound_runtime` is `#[inline(never)]`.* With the new `halt_forever` the compiler inlined it into its one caller, and `kernel-check` resolves its indirect call by that symbol; it was out of line before, so nothing a syscall pays changes.

*Item 3, a silent halt names its site* (same commit). `syscall/live.rs`'s `halt_forever` is `#[track_caller]` and writes `[ERROR][syscall] halt line=<N>` before `cli; hlt`; no call site changed. A site inside a closure reports the closure's own line. Guest-test builds write nothing.

*Review.* No defect found. Noted, none needing a change:
- A CPU with interrupts off can now wait for another CPU's record instead of dropping its own. The wait ends when that record does (milliseconds under KVM); it reaches the bound only when the holder has stopped inside a record. A job that makes the kernel log (a refused map writes a capacity record) can so delay another CPU's record by one record's time; it cannot starve it, since the waiter retries every few nanoseconds and the job must re-enter the kernel to log again.
- The count is read before the report's own last two lines are written, so a drop of one of those shows as the line missing, which the check also fails on.
- The identity is 8 bits; two CPUs with the same low APIC byte would read each other's record as their own and refuse. Not reachable at the CPU counts the kernel supports.

*Item 2, the churn job's status 2* (Wyrmroot `e3dedad`, `9a5f537`, `a2e1597`). A memory probe of `hello` that fails now ends its job with `0x4D00_0000 | round << 16 | site << 8 | code`: `site` is one of 58 numbered places (`userspace/hello/src/probe.rs`, `ProbeSite`), `code` the low byte of the negated kernel status (0 for a data check), `round` the rounds a churn loop completed, saturating at 255. The check decodes it into its failure messages ("hello failed at site 39 with kernel status -13 after 66 rounds") and prints the job's result when a churn job "never reached its loop". The three churn loops moved into the library behind a trait so host tests drive them.
- *What it showed.* With that and the fixed gate, 5 of 10 `--kvm --smp` boots failed, every one as `churn-commit`'s `memory_object_create` refused with `NO_RESOURCES`, after 66, 66, 83, 97 and 147 rounds. The other 5 passed with `records-dropped=0`.
- *The cause, measured.* A throwaway kernel probe (`lane/m8-refusal-probe`, `a6d6675`, on `ad9eaac`; never merged) logged the first eight refused creates of a boot with the admission's own numbers. In 4 of 12 boots a job's create was refused, every time as `where=objects class-usage=64 class-limit=64 live=0 finalizing=64 owed-objects=64`, with the page class near its limit too (`page-usage` 117,734 to 130,303 of 131,072): the job held no object, and all 64 the limit counts were closed and owed their finalization. `churn-commit` (`pages=65536`) and `slow-ready` (`pages=131072`, which ignores the refusal) both reach it. `ObjectRegistry::charged` counts a `Finalizing` slot, as §10 designed: usage is the live slots whose tag names the group. Once two closed 256 MiB objects fill the page budget, each further round is a create, a commit refused at once and a close, far faster than the 128 finalize steps each big object needs, so closed objects pile up to the limit. It needs a job with a CPU to itself and real syscall speed, which is why only KVM on four CPUs showed it.
- *The fix in the probes*, as §13.4 decided: `churn-create` and `churn-commit` wait a `NO_RESOURCES` create out, 10 ms at a time on a channel nothing is sent on, and retry; 500 refusals in a row end the job with its own site. A round whose create succeeds makes no extra call.
- *The kernel's behaviour is a finding*, in §9 and scheduled to step 2: a program that closes faster than the owed steps drain is refused while it holds nothing, and the SDK's `mmap` returns that as `ENOMEM`.

*Item 4, the check requires no dropped record* (Wyrmroot `e3dedad`): `records-dropped=0` in the step report of both boots of a check; a missing line fails too.

*Not covered by a host test.* The `cpuid` identity, the TSC bound's real value and the live COM1 path; the halt record reaching COM1 and `#[track_caller]`'s line at a real site (no boot has halted); the guest-only probe sites in `stream_main.rs` and the check's wiring of the decoder. The gate's waiting, refusing, counting and forcing, the report's closing lines, the status encoding, the churn loops and the two parsers are host-tested.

*Checked by the coordinator.* Deepwyrm `ad9eaac`: fmt, clippy (236 / 86), kernel-check, 1,540 host tests. Wyrmroot `a2e1597`: fmt, clippy, 1,274 unit tests, 100 + 5 `xtask` tests. Both merges leave their lane's tree unchanged, so the boots below, made on the lanes, are the merged pair's.

*Exit boots* (`dev-boot --check --sdk`, Deepwyrm `ad9eaac`, Wyrmroot `a2e1597`, SDK `56eb579`): `--kvm --smp` 20 of 20, `--kvm` 10 of 10, and one each plain, `--smp` and `--icount`; every boot with `records-dropped=0`. The probe kernel passed 12 more `--kvm --smp` boots with the same Wyrmroot. Step 0 is done.

*Lanes.* `m8-records` and `m8-churn-status` are merged and retired. `lane/m8-refusal-probe` (`a6d6675`) was kept as a throwaway and deleted with step 1's probe lane (§13.11).

### 13.11 Step 1 as built and measured (2026-11-17)

Built by two Opus workers from §13.5 and the coordinator's briefs, reviewed by the coordinator, merged as Deepwyrm `a52625a` (lane commits `069a4a5`, `f56a7ed`) and Wyrmroot `a0c2b5e` (`e7b7953`, `7f2ac85`); the SDK stays `56eb579`. These were committed unsigned while the signing key was locked and were re-signed on 2026-11-18 with their trees, messages and dates kept; the hashes here are the signed ones, and the root repository's `RESIGN_2026-11-10_HASH_MAP.txt` maps the old to the new (old tips: `refs/backup/pre-resign-2026-11-18`).

*Kernel report lines* (`arch/x86_64/step_report.rs`), before the closing lines:
- `faults served= total-us= longest-us= sync-us= lookup-us= admit-us= commit-us= tables-us= return-us=`
- `fault-passes served= already-present= released= retry= unserved= exhausted= fill-in-serves=`
- `t-lock cpu= source=<gate|syscall|fault|idle|other> count= waited= wait-us= wait-longest-us= held-us= held-longest-us=`, one per nonzero CPU and source
- `admission page-scans= object-scans= slots= reservations=`
- `commit-steps count= admit-us= take-us= rest-us=`

*Guest.* `hello touch-loop <MiB> <rounds>` prints `touch-loop size-mib= rounds= pauses= min-ns-per-page= median-ns-per-page= max-ns-per-page=`. The check runs `touch-loop 64 20` in its first boot and, under `--smp`, three at once in its second; it requires the `faults` line with at least 327,680 served and prints the kernel's mean and parts.

*Where the build differs from §13.5:*
- *Raw TSC stamps.* §13.5 named `step_report::now()`, which takes the clock's lock and, under TCG, reads the PM timer; at about 19 stamps a fault that would have measured the clock. The stamps are `rdtsc`, converted at report time with the measured TSC rate. An acquisition of T served at once reads the TSC twice, one that waits three times.
- *Three at once, not four.* A shell holds three jobs and the foreground `run` is one, so two are spawned and one runs in front.
- *The concurrent run is in the second boot*, so the first boot's `faults` line is one job's alone.
- *`waited=`* counts the acquisitions that found T held.
- *`dev_boot.rs` is split by responsibility* (it had passed 1,600 lines): `dev_boot/qemu.rs` starts and observes the machine, `dev_boot/shell.rs` is the serial shell session; a pure move.

*What the stamps cost.* Three KVM boots each of main's kernel (`ed52844`) and the timing kernel with the same Wyrmroot, interleaved: the median first touch is 14,861 ns against 15,215 ns on one CPU and 13,597 ns against 13,840 ns on four. The stamps add about 2%.

*Checked by the coordinator.* Deepwyrm `f56a7ed`: fmt, clippy (236 / 86), kernel-check, 1,552 host tests. Wyrmroot `7f2ac85`: fmt, clippy, 1,291 unit tests, 105 + 5 `xtask` tests. `dev-boot --check --sdk`: plain, `--smp`, `--kvm` and `--kvm --smp` on `f56a7ed` + `e7b7953`; `--kvm` three times and `--kvm --smp` three times more for the numbers; `--kvm` and `--kvm --smp` on the probe kernels below with `7f2ac85` and with merged Wyrmroot `a0c2b5e`. Every one of these boots passed with `records-dropped=0`. (Main's kernel with the new Wyrmroot, booted only for the comparison below, fails the check as it must: it has no `faults` line.)

**The numbers.** All under KVM on the development host (AMD Ryzen 7 9800X3D), `touch-loop 64 20`, so each is a guest's time and none stands for hardware. A first touch as the program sees it:

| | median ns a page |
|---|---|
| One job, one CPU | 15,196, 15,253, 15,195 |
| One job, four CPUs | 13,829, 13,840, 13,852 |
| Three jobs at once, four CPUs | 30,596, 30,851, 30,860 |

Three jobs together touch a page every 10.3 µs against one job's 13.8 µs: 1.34 times one job's rate on three CPUs. For scale, `memory_object_commit` commits a page in about 27 ns (13.8 µs a 512-page step).

*Where one first touch goes* was split further by a throwaway probe kernel (`lane/m8-hold-sites`, four commits on `f56a7ed`, `aee3165` to `1cd5518`, never merged; its boots' medians, 14.9 to 16.1 µs a page on one CPU, bracket the timing kernel's 15.2). One job, one CPU, 569,254 served faults, mean nanoseconds a fault (`.tmp/dev-boot/1794946661058086241/com1.log`):

| Part | ns | Of which |
|---|---|---|
| The gate before the serve | 5,791 | `validate_live_syscall_boundary`: three control-register reads 3,449 (a later boot split them: CR4 1,839 and 1,609 for its two reads, CR0 8); ten MSR reads 2,209, of which IA32_EFER alone 1,785; everything else 133 |
| The serve wrapper's synchronising hold | 693 | a hold of T of its own |
| Taking T for the serve | 16 | |
| Before the inner serve | 610 | |
| Lookup | 1,065 | identity 43, mapping 173, paging session 213, commit cost 128, the page-table walk that counts missing tables 509 |
| Admission | 878 | two scans of the registry's 640 slots and its 64 reservations |
| Commit (frame taken and zeroed) | 471 | |
| Tables | 2,883 | the leaf's publish 2,803: validate 55, journal built 101, descriptor 222, present check (a walk) 258, authorise 107, candidates 164, `map_page` (a walk) 1,141, apply 635 (stage 73, re-read and compare 169, write 366, roles 27), outside 120 |
| Return | 1,961 | authorise 1,664: its synchronising hold and taking T 669, identity 51, session 106, validating the frame 667, after 171 |
| **Total** | **14,368** | |

The program's 14.9 µs a page is this plus the exception's entry and exit and two more holds of T after the timed part.

*The gate.* 5.7 µs of a 14.4 µs fault is `validate_live_syscall_boundary`, and 5.2 µs of that is three reads: CR4 twice (1.8 and 1.6 µs) and IA32_EFER (1.8 µs). CR0 reads in 8 ns and each of the other nine MSRs in about 35 ns. KVM intercepts reads of CR4 and EFER on AMD processors, and these three cost what such a trap costs; the host side was not inspected. The fault gate runs the check on every pass, as the timer gate does before its `iretq`. A syscall does not run it: one boot read EFER 581,313 times for 569,254 faults and made 4.5 million syscall holds. On hardware no hypervisor intercepts them; what the check costs there is not measured.

*The holds.* A served fault takes T six times, each `with_synchronized_runtime_at_safe_point` taking it twice (once in `synchronize_scheduler_current_at_safe_point_detached`, once for its operation): the serve, the return's authorisation, and the reschedule check. One CPU, mean held a fault: the serve 6,008 ns, the authorisation 1,224, the reschedule check 763, and the three synchronising holds 528, 322 and 225; 9,070 ns in all. A syscall takes T in the same pairs.

*Three at once* (four CPUs, second boot, 1,021,682 served, `.tmp/dev-boot/1794946760130623656/com1-reboot.log`): a fault's 30.2 µs is the same work plus waiting for T. The gate is 5,846 ns and the tables 3,129, as with one job; the waits are 17.6 µs a fault over the six acquisitions (3.8, 3.6, 3.5, 4.3, 2.0 and 0.5 µs), nearly every acquisition finds T held, and T is held 8.7 µs a fault. Three CPUs each holding T for 8.7 µs of every fault cannot touch a page more often than every 8.7 µs between them; they manage 10.3.

*The CPU index.* `current_cpu_index()` reads IA32_GS_BASE and searches the entry records for the value. One job on one CPU made 34.7 million such reads inside its 569,254 served faults, 61 a fault, and the boot made 94 million (`.tmp/dev-boot/1794947207688462357/com1.log`). With three jobs it is 261 a fault, 205 of them in T's wait loop, which reads it on every spin through `service_local_tlb_shootdown`. A read took at most 30 ns with the probe's own two TSC reads around it, so 61 are at most 1.8 µs of a fault; a read's own cost is not measured.

*The commit step* (§13.8's carried item): 92,529 steps of 512 pages took 13.8 µs each in the step: admission 1.9 µs (the same two scans), taking and zeroing the frames 11.5 µs (22 ns a page), the rest 0.4 µs. Its time is the frames; the scans go with step 2. Closed.

*The role table in 2 MiB pages* (§13.8's carried item): the parts that read the role table are the commit cost (128 ns), the commit (471), the descriptor (222) and the leaf's authorisation (107). None is a part worth a boot with the table in 1 GiB pages. Closed as not shown.

*Lanes.* `m8-fault-timing` and `m8-touch-loop` are merged and retired. `lane/m8-hold-sites` (`1cd5518`), the probe above, and `lane/m8-refusal-probe` (`a6d6675`) were deleted on Mike's word (2026-11-17, "Delete the lanes only"); the probes' numbers are the ones recorded here, and their boots' logs stay under `.tmp/dev-boot/`.

*What it decides.*
1. One job's first touch is not slow because of the lock. It is slow because of one check that traps four times (40%), a general page-table journal walked three times to write one leaf (23% with the lookup's walk), six lock holds where one would do, and two registry scans (6%).
2. Three jobs are slow because of the lock: T is held for 8.7 µs of each fault, in six pieces, each waited for.
3. So the order is: remove what a fault does not need (§13.12, §13.13 parts a to c), measure, and then decide from what is left in the hold whether a fault must leave T (§13.13 part e). The candidates of §13.7 that move zeroing out of the hold are worth at most the commit's 0.47 µs and are not built now.

### 13.12 Step 2: usage that is kept, and a refusal only when nothing is owed: design (2026-11-17; approved by Mike 2026-11-18; built and merged: §13.15)

Two parts. Part a is the outline of §13.6 made exact; part b is the finding of §13.10.

**Part a: each group's usage is kept in the registry.**

*State.* `ObjectRegistry` gains two arrays indexed by registry slot: `usage_pages: [u64; CAPACITY]` and `usage_objects: [[u16; 7]; CAPACITY]`, and, for part b, `finalizing_pages` and `finalizing_objects` of the same shapes. A TaskGroup is a registry object, so the entry for a group is the one at the group's own slot. An entry counts only for the generation that holds the slot now.

*The one rule for every write.* A change of `(objects of class c, pages)` for a tag is applied, for each group the tag names, to the entry at that group's slot if the slot's generation is the one in the group's identity and the slot is not vacant or retired; otherwise it is skipped. A group whose slot is released has its entries zeroed in that release. So a tag that outlives its group (`task/quota.rs`: a group's key is never reissued) changes nothing after the group is gone, and a new object in the same slot starts from zero.

*The writes*, all inside `object/mod.rs`, whose fields are private:
- a slot created with a tag: plus one object of its class;
- `set_charge_pages`: the difference in pages;
- `lower_finalizing_charge_pages`: minus the frames, from `usage_pages` and `finalizing_pages`;
- a slot passing from live to finalizing: its object and its pages are added to the finalizing entries;
- a slot released: minus its object and its remaining pages, from usage and, if it was finalizing, from the finalizing entries;
- a reservation made, changed or released (`reserve_pages`, `reserve_owed_backing_pages`, `release_reserved_pages` and the owed backing's release): the difference in pages; an owed backing's reservation counts as finalizing, since its frames are freed by owed steps.
The worker lists every write of `tags`, `pages`, `reserved` and a slot's state before changing any, and the list goes in the record.

*The reads.* `charged_pages(group)` and `charged(group, class)` return the entry (zero for a stale identity). `admit_quota` and `group_memory_budget` are unchanged.

*The check that the present design gave for free.* Usage was derived so that no release path could be wrong. The scans stay, renamed `charged_pages_by_scan` and `charged_by_scan`:
- in host tests, a helper compares every group's entries with the scans after every registry operation of the existing tests, and a new randomised test drives creates, charges, closes, stepped finalization, reservations and group deaths with the same comparison;
- in the kernel, the step report's last hold compares every live TaskGroup once and prints `usage-check groups=<n> mismatches=<n>`; the check requires `mismatches=0` in both boots.

*Expected.* Admission falls from 0.88 µs a fault and 1.9 µs a commit step to a few loads. Kept if the first touch and the commit step are faster by measured time.

**Part b: a create or commit is refused for quota or memory only when no owed work could admit it.**

Today a job that closes faster than owed steps drain is refused `NO_RESOURCES` while it holds nothing (§13.10), and a page fault in the same position already frees owed memory and comes again. The create and the commit do the same:

*The rule.* A refusal is waited out when
- it is a quota refusal by group G for a class, and G's finalizing entry for that class is not zero, or a dead job's teardown is owed; or
- it is `NO_MEMORY`, and any finalization or teardown is owed.
Otherwise it is returned as today. So a quota refusal is returned only when everything G is charged for is held by something live.

*Waiting.* The hold that met the refusal takes its owed step (`allow_teardown_step`, `drain_finalizers`, as the fault's wrapper does) and the call goes to its next step safe point, where it tries again; a quantum that ends parks the call as the stepped calls park. Each hold takes one owed step, so the wait ends when the group's finalizing weight is freed or the admission succeeds.
- `memory_object_commit` (`run_commit`): a step refused under the rule reports "not done" with `next` unchanged.
- `memory_object_create` (`handle_deferred_output`): its first hold, which reserves the pages and admits the object, becomes a step safe point in a loop; a refusal under the rule drains and loops. A call parked there is a new `ParkedCall::Admission { request }`, resumed by running the request from its start. The final hold admits again; a refusal there under the rule abandons the backing through the existing path and restarts the call.
- `dma_map`'s commit and the fill-in's commits use `commit_on_demand_step` and take the same change.
- `admit_quota` reports which group refused, so the rule can ask that group's entry.

*What a program sees.* `mmap` and `memory_object_create` no longer fail for memory the caller's own closes are still freeing; the SDK is unchanged. A group truly at its limit is refused at once, as now.

*The regression test.* The churn probes' wait for a refused create (§13.10) is removed: a refusal ends the job again, and `churn-commit` on four CPUs under KVM is the test (it failed 5 boots of 10 before the probes waited). `touch-loop` requires `pauses=0`. Host tests drive the rule through the registry and the create and commit adapters.

*Bounded by.* The finalizing weight of the refusing group, which only that group's own closes add to. A job cannot make another group wait: another group's refusal asks its own entry.

### 13.13 Step 3: a first touch without what it does not need: design (2026-11-17; approved by Mike 2026-11-18; parts a to d built and merged: §13.15)

Five parts in the order of what the measurement shows. Each is built, booted and kept only if the first touch is faster by measured time, one job and three.

**Part a: the fault gate does not run the boundary check.** `native_runtime_user_page_fault` stops calling `validate_live_syscall_boundary()` in its loop. The check compares CR0, CR4 and ten MSRs with the values the kernel installed. Only kernel code can write them, and no path a fault runs writes them; a syscall returns to the same program without the check. The timer gate keeps it, so a running Thread's CPU is still checked at every timer interrupt taken from userspace, and the other eight callers are unchanged. Expected: 5.7 µs of 14.4 under KVM; unmeasured on hardware, where it is smaller. *This removes a check, so it is Mike's decision* (§13.14).

**Part b: one hold where the wrapper takes two.** `with_synchronized_runtime_at_safe_point` takes T once. In that hold it does what `synchronize_scheduler_current_at_safe_point_detached` does first (the Stop check; a terminal scheduler-current, for which it releases, spins and takes T again; `prepare_scheduler_root_switch`), and when no root switch is prepared, which is every time the Thread's root is already active, it runs the operation in the same hold. When a switch is prepared it releases T, executes and commits the switch as today, and takes the hold again from the top. The second Stop check of today's second hold is the first check of the one hold. The other callers of the detached function keep it. This halves the holds of every syscall as well. Expected for a fault: three holds fewer, about 1.1 µs of holds with one job, and three of the six waits with three.

**Part c: the fault's return in the serve's hold.** `serve_user_page_fault` takes the frame. When the outcome is one that returns to the program (`Served`, `AlreadyPresent`, `Released`), the same hold then runs `authorize_timer_return(frame)` and reads `has_reschedule_request()` (after the BSP's pending timer expiries, as today), and returns both with the outcome. The gate's separate authorise and reschedule calls go; its Stop polls stay where they are, and a Stop published during the hold is taken by the poll after it, as now. The frame is validated against the mappings in the hold that published the leaf, which is stricter than today. With part b a served fault takes T once.

**Part d: fewer reads of the CPU index, then a cheaper one if it still shows.** After parts b and c a fault takes T once where it took it six times, and most of its 61 reads go with the five holds. Then:
1. T's wait loop passes the CPU its handle already holds to `service_local_tlb_shootdown`, so a spin reads no MSR.
2. The builder counts the reads a fault still makes (the probe's `fault-gs` line, in a throwaway lane) and times a fault with `current_cpu_index()` answered by `RDPID`: IA32_TSC_AUX is written with the CPU's slot when its boundary is installed and joins the MSRs the boundary check verifies, and `current_cpu_index()` uses `RDPID` when CPUID reports it and the GS pair otherwise. A program can read TSC_AUX and cannot write it. Kept only if the fault is faster by measured time.

**Part e, designed after a to d are measured: the leaf's publish, and whether a fault leaves T.**
- *The publish.* Writing one leaf costs 2.8 µs, and the lookup's count of missing tables 0.5 µs more, because the general journal is built twice and the tables are walked three times (`touch_table_cost`, `present_leaf_matches`, `map_page`), then every entry is read again before the write. The journal is the mechanism that authenticates every page-table write against the frame roles, so a cheaper path for one leaf is a change to it and gets its own design and security review. It comes after parts a to d because its share of the fault roughly doubles once they land.
- *Off the lock.* After step 2 and parts a to c the hold is about the lookup, the commit, the tables and the frame's validation: about 6 µs of a fault of about 7. Three jobs would then still be bound by T. Whether a fault takes a lock of its address space instead, and what T must still cover, is designed from that measurement, with the candidates of §13.7.

*Host tests.* §13.8's carried item (the fault gate, fill-in and commit step have no host tests) is built with part c, which changes the gate's shape: the gate's decisions (which outcomes return, when the return is authorised, when a reschedule is taken) move behind the runtime trait the host can implement, and are tested there.

### 13.14 Decisions this asks of Mike

1. Approve step 2 as designed (§13.12): usage kept in the registry with the scan as its check, and a create or commit refused only when no owed work could admit it.
2. Approve step 3 part a (§13.13): the fault gate stops running the boundary check, which the timer gate keeps. The alternative is to keep it and accept 5.7 µs a fault under KVM.
3. Approve step 3 parts b to d (§13.13).
4. Approve that part e (the leaf's publish, and a fault off T) comes back as its own design after a to d are measured.

**Mike, 2026-11-18: "Approve all four."** Built in this order: step 3 parts a, b and c in one lane, each its own commit and each timed by itself; step 2 part a beside it; then step 2 part b and step 3 part d on the merged result.

### 13.15 Steps 2 and 3 parts a to d as built and measured (2026-11-18)

Built by Opus workers from §13.12, §13.13 and the coordinator's briefs; reviewed (the security review included, on Mike's standing word), checked and booted by the coordinator. Every commit is signed.

| | Deepwyrm | Wyrmroot |
|---|---|---|
| Step 3 parts a to c | `c8057c0` (`b706f19`, `f06a525`, `fd5254e`) | |
| Step 2 part a | `a99fc7b` (`f6e3741`, `396c6bd`, `d360196`, `e84a329`) | `2e0af99` (`329577e`) |
| Step 2 part b | `c9c85d4` (`d92cf47`) | `038d8c2` (`3515f49`, `d988df2`, `4b482f0`) |
| Step 3 part d | `f1cfca0` (`a338ae8`, `3beb2d6`, `67d0166`, `9a6968c`, `cf18c20`) | |

**The numbers.** As in §13.11: KVM on the development host, `touch-loop 64 20`, median nanoseconds a page as the program sees it, one value a boot. Builds with the same run number were booted interleaved in that run; values from different runs differ by up to about 15% at these sizes, so only rows of one run compare builds.

| Run | Build | One job, one CPU | One job, four CPUs | Three jobs at once, each |
|---|---|---|---|---|
| 1 | before step 3 (`2497c3b`) | 15,851, 16,746 | 14,164, 14,229 | 32,012, 36,113 |
| 1 | part a (`b706f19`) | 5,767, 6,015 | 4,917, 5,079 | 16,177, 22,097 |
| 1 | part b (`f06a525`) | 5,393, 5,573 | 4,680, 4,538 | 14,967, 15,057 |
| 1 | part c (`fd5254e`) | 4,650, 4,680 | 4,056, 4,147 | 13,137, 13,453 |
| 2 | parts a to c (`c8057c0`) | | | 14,091, 14,059 |
| 2 | step 2 part a (`e84a329`) | | | 11,485, 12,543 |
| 3 | step 2 part a (`a99fc7b`) | 3,925, 3,943, 3,872, 4,053 | 3,329, 3,347, 5,050, 3,493 | 11,049, 11,190, 10,547, 13,148 |
| 3 | the lock's hook is passed the CPU (`a338ae8`) | 4,004, 5,181, 4,011, 4,019 | 3,410, 3,390, 5,106, 3,538 | 13,572, 10,906, 10,852, 12,265 |
| 3 | and the index is read with `RDPID` (`3beb2d6`) | 2,417, 2,376, 2,355, 2,460 | 2,060, 2,024, 2,006, 2,464 | 6,854, 6,302, 7,777, 7,514 |
| 4 | steps 2 and 3 parts a to c (`c9c85d4`) | 4,003, 3,993, 5,103, 3,952 | 3,995, 4,121, 3,454, 4,720 | 11,613, 15,059, 11,241, 12,910 |
| 4 | `RDPID` with the hook change (`9a6968c`) | 2,448, 3,480, 2,405, 2,374 | 2,165, 3,399, 2,051, 2,819 | 7,884, 8,294, 11,252, 7,469 |
| 4 | `RDPID` alone (`cf18c20`) | 2,454, 2,419, 2,507, 2,393 | 2,083, 2,400, 2,094, 2,378 | 10,977, 10,440, 6,934, 7,226 |
| 5 | `RDPID` with the hook change (`9a6968c`) | | 2,054, 2,088, 2,130, 2,205, 2,197, 2,238, 2,086, 2,034 | 7,811, 6,823, 8,317, 8,941, 9,981, 7,626, 8,056, 7,405 |
| 5 | `RDPID` alone (`cf18c20`) | | 2,095, 2,415, 2,252, 2,263, 2,144, 2,255, 2,034, 2,007 | 7,981, 7,945, 9,603, 7,953, 11,098, 7,290, 7,128, 7,322 |

One job's first touch fell from about 15.2 µs on one CPU and 13.8 µs on four (§13.11) to about 2.4 µs and 2.1 to 2.4 µs. In the kernel a fault is now about 2.1 µs on one CPU (`sync`, the part before the lookup, in which T is taken, 220 ns; lookup 285; admission 30; commit 245; tables 790; return 545) against step 1's 13.8.

**Step 3 parts a to c** (§13.13). Built as designed:
- *a.* `native_runtime_user_page_fault` no longer calls `validate_live_syscall_boundary()`. This is the 9 to 11 µs between the first two rows: more than the gate's own 5.8 µs of §13.11. In the kernel's own parts the lookup, the commit and the tables each roughly halved in the same step (step 1: lookup 1,066, commit 475, tables 2,770 ns; after parts a to c and step 2a: 422, 353, 1,388), and no code of theirs changed. Why is not measured.
- *b.* `with_synchronized_runtime_at_safe_point` takes T once (`safe_point_hold`, whose result is `Stop`, `TerminalCurrent`, `Switch(prepared)` or `Ready`); a prepared root switch releases, executes and takes the hold again. Every syscall takes half the holds it took.
- *c.* The runtime trait's `serve_user_page_fault(cr2, error, frame)` returns a `FaultPass`: the outcome and, for an outcome that returns to the program, the authorisation of the frame and the reschedule request, read in the hold that served. The gate's decision is `fault_gate_action(&FaultPass)` in `syscall/native.rs`, a function of that value alone, tested on the host for every outcome.
- *Not built with part c:* host tests of the fill-in and of the commit step. Part c changed only the gate's shape. They go with part e, which changes both (§13.8's row is corrected).
- Checked on `fd5254e`: fmt, clippy (236 / 86), kernel-check, 1,556 host tests; `dev-boot --check --sdk` plain and `--smp`, and `--kvm` and `--kvm --smp` twice at each of the three commits; `records-dropped=0` in every boot.

**Step 2 part a** (§13.12). Built as designed: `ObjectRegistry` keeps `usage_pages`, `usage_objects`, `finalizing_pages` and `finalizing_objects`, indexed by the group's own slot, written only through `change_usage`, which applies a change to a group whose slot still holds that group's generation and is live or finalizing, and panics on overflow or underflow. A released slot's entries are zeroed. The scans stay as `charged_pages_by_scan`, `charged_by_scan` and `finalizing_by_scan`.
- *Where the build differs.* The design compared live TaskGroups once, at power-off. By then the job groups a boot made are gone, so the kernel also compares each TaskGroup when it ends (`e84a329`), and `usage-check groups=<n> mismatches=<n>` counts both. The report's `admission` line, which counted scans, is gone.
- *Measured.* The admission part of a first touch fell from 753 to 1,119 ns to 32 to 46 ns, and three jobs at once from about 14,100 ns a touch each to 11,500 to 12,500 (run 2). One job's medians did not move outside the noise between boots.
- Checked on `e84a329` with Wyrmroot `329577e`: fmt, clippy (236 / 86), kernel-check, 1,565 host tests; Wyrmroot fmt, clippy, 1,292 unit tests, 106 + 5 `xtask` tests; `dev-boot --check --sdk` plain, `--smp`, `--kvm` and `--kvm --smp` twice. Every boot: `mismatches=0` (48 groups compared in a first boot, 15 to 18 in a second), `records-dropped=0`.

**Step 2 part b** (§13.12). `TaskAuthority::quota_refusal_owed(tag, class, needed, usage, finalizing)` is the rule; a hold that meets an owed refusal takes its owed step (`take_owed_step`: `allow_teardown_step` and `drain_finalizers`) and the call comes again at its next step safe point.
- *The rule as built is narrower than §13.12's.* The design waited whenever the refusing group's finalizing entry was not zero. As built a quota refusal is owed only if every group that refuses now would admit the request with its finalizing weight gone, or a dead job's teardown is owed. A request that could not be admitted even after every owed step is refused at once.
- *The calls.* `memory_object_create`'s first hold loops over step safe points and parks as `ParkedCall::Admission { request }`; its final hold restarts the call. `memory_object_commit`, `dma_map`'s commit and the fill-in's commits report `CommitStep::Owed` and keep `next`. The page fault asks the same rule (`serve_refusal_owed`). The report gains `admission-waits create=<n> commit=<n> fault=<n>`.
- *Wyrmroot.* The churn probes and `touch-loop` call create once and a refusal ends the job; the five probe sites that existed only for the wait are retired (56, 57, 58, 60, 62), and `touch-loop` prints no `pauses=`. The check requires the `admission-waits` line in both boots.
- *The regression test.* `--kvm --smp` passed 12 boots of 12 with these probes; the same probes failed 5 of 10 before they waited themselves (§13.10). Every first boot waited out creates (196 to 391), and 7 of the 12 waited out commits (8 to 15,732 passes).
- *Properties, from the coordinator's review:*
  - *Low, carried (§13.8):* a group truly at its limit, while any dead job's teardown is owed, takes owed steps and is refused only once that teardown is done, whether or not that teardown could admit it. It cannot wait longer than the teardown owed at that time takes, and each of its holds does one step of it; the page fault already behaved so.
  - A `NO_MEMORY` wait in a commit step keeps the pages the step committed before the refusal; the step is "not done" from the page that was refused.
  - A create refused because all 64 reservation slots are held is still returned `NO_RESOURCES`: the rule asks usage, not slots. This is §13.8's carried item (bound the owed backings one TaskGroup may hold), which stays where it is: after step 2, in M8.
  - A job cannot make another group wait: another group's refusal asks its own entries.
- Checked on `d92cf47` with Wyrmroot `4b482f0`: fmt, clippy (236 / 86), kernel-check, 1,571 host tests; Wyrmroot fmt, clippy, 1,288 unit tests, 107 + 5 `xtask` tests; `dev-boot --check --sdk` plain, `--smp`, `--kvm` 3 of 3 and `--kvm --smp` 12 of 12; `mismatches=0` and `records-dropped=0` in every boot. Merged `main` (`c9c85d4`): 1,566 host tests, the five fewer being the source-text tests below.

**Step 3 part d** (§13.13).
- *Item 1, the lock's wait loop is passed the CPU* (`a338ae8`): not faster by measured time, by itself (run 3) or on top of `RDPID` (runs 4 and 5: one job the same; three jobs' medians 7,934 against 7,949 ns over eight boots each). Not kept: reverted in the lane (`cf18c20`).
- *Item 2, `RDPID`* (`3beb2d6`): kept. IA32_TSC_AUX holds a CPU's slot plus one, so zero is "not installed". The boundary install writes it and reads it back, and the boundary check verifies it, on a CPU that has the MSR (`SyscallMsrPlan.tsc_aux: Option<u64>`). `current_cpu_index()` executes `rdpid` when the BSP reported it at its install, and takes the value only if it is in range and names an installed slot; otherwise the GS pair answers as before. A program can read the value and cannot write it.
- *Two holes in the design, found by the worker while building and closed before the merge.*
  1. An AP before its own install could carry a TSC_AUX left by firmware that named another CPU's slot. Every CPU zeroes the MSR at the first statement of its first Rust function (`prepare_cpu_identity_at_cpu_entry`, called from `dw_kernel_rust_entry` and `dw_x86_64_ap_higher_half_entry`).
  2. An AP without `RDPID` on a machine whose BSP chose it would raise #UD at its first lookup, the panic reporter's included. Such an AP halts at that same first statement (`cpu_may_join`, `9a6968c`) and the registry is not told, since nothing that could look up the index may run there. The BSP's wait for it then ends the boot: "AP n did not park: Timeout" (`lib.rs`, `wait_until_parked` over `H1_AP_PARK_POLL_LIMIT`); there is no path that continues with fewer CPUs.
- *Which boots run which path.* `qemu64`, the CPU of a boot without `--kvm`, has neither `RDTSCP` nor `RDPID`, so those boots run the GS-pair path; `--kvm` boots on the development host run `RDPID`.
- *Where the time went.* The commit changes only how the index is read, and a fault on one CPU fell from about 3.5 µs to 2.1 in the kernel: tables 1,450 to 790 ns, return 950 to 545, lookup 440 to 285, `sync` 380 to 220.
- *Not done:* the count of index reads a fault still makes (§13.13 part d, item 2's `fault-gs` line). The timing decided the part without it.
- Checked on `cf18c20` with Wyrmroot `038d8c2`: fmt, clippy (236 / 86), kernel-check, 1,573 host tests; `dev-boot --check --sdk` plain and `--smp`, `--kvm` 4 of 4 and `--kvm --smp` 12 of 12; `mismatches=0` and `records-dropped=0` in every boot.
- The lane's merge of `main` (`67d0166`) and its revert (`cf18c20`) carry git's default messages and so no `Co-Authored-By` trailer; both are the worker's.

**Three jobs are bound by T.** With everything above merged, one job on four CPUs touches a page every 2.1 to 2.4 µs, and each of three jobs every 7.9 µs (the median of runs 4 and 5's twelve boots of `cf18c20`; they range from 6.9 to 11.1): a page every 2.6 µs between them, less than one job's rate. In the kernel such a fault is 6.1 to 6.9 µs in the faster boots, of which 4.3 to 4.9 µs is `sync`, the part in which T is taken, against 160 to 310 ns for one job. Three CPUs are bound by one lock, as §13.11 predicted they would be once the work a fault does not need was gone. The three-job boots fall into two groups, around 7 and around 10 to 11 µs, in both builds of run 4; why is not measured.

**Source-text tests deleted** (Mike, 2026-11-18: "Delete the source-text test", then "Survey the other four and delete any that read source"). `kernel/tests/x86_64_h1_live_contract.rs` (three tests that searched `lib.rs`, `primordial.rs` and `debug/mod.rs` for strings; `68db3b8`), and two of the seven tests of `kernel/tests/toolchain_lane_contract.rs`, which searched `tools/pinned-cargo` and the toolchain identity files (`92113a2`). The survey found the rest to be behaviour tests: `x86_64_smp_artifact.rs` and `x86_64_entry_contract.rs` assemble and link real code and inspect the artifact, or feed the production manifests through the production parsers; `context.rs` includes its assembly for the build. Wyrmroot's file-reading tests check generated output. The root Python suites, Glasswyrm and Prismdrake were not surveyed.

**Lanes.** `m8-fault-gate`, `m8-usage`, `m8-usage-check`, `m8-owed-wait`, `m8-churn-test` and `m8-cpu-index` are merged and retired.

**Next.** Part e (§13.13) comes back to Mike as its own design: the leaf's publish, a first touch off T, and the host tests of the fill-in and the commit step. It is §13.16.

### 13.16 Step 3 part e: a first touch off the runtime lock: design (2026-11-18; approved by Mike the same day; built: §13.17)

Read at Deepwyrm `4c00faf`. The measure to beat is §13.15's: one job touches a page every 2.1 to 2.4 µs, each of three jobs every 7.9 µs, and the three together make fewer pages than one.

**What the hold is.** One served fault takes T once and holds it for about 1.9 µs (one CPU, §13.15): lookup 285 ns, admission 30, commit 245, tables 790, return 545. Under it:

| What the fault uses | Guarded by |
|---|---|
| This CPU's scheduled Thread, Process and active root (`CpuSharedState`) | T |
| The Thread's Process (`tasks`), and that the scheduler runs this Thread here (`execution`) | T; the scheduler has its own lock and is outside T's value |
| The mapping at the address (`regions.root_mapping_at`) | T |
| Admission and the charge (`registry`, `tasks`) | T |
| The page's commit cost, the commit (frame, zeroing, the backing's index), the tables and the leaf | P, taken beneath T |
| The frame's return (`authorize_timer_return`): identity under T, then P taken a second time for a second session, and `regions` for an address whose on-demand page is absent | T and P |
| The reschedule request, and on the BSP the pending timer expiries | the scheduler's own lock; the expiries' own lock |

Three facts make a path without T possible, and none is new machinery:
1. *P can already be held with no T.* `PagingLock::guard_free_access` consumes a `GuardFree`, the proof that this CPU holds no T guard, and the usercopies of the family A and family B syscalls run so (`handle_guard_free_usercopy` and its siblings). The order "T then P, never P then T" stays a type fact.
2. *What identifies the faulting Thread is readable without T.* `CpuOwnedState` is owner-local: `physically_executing.thread` and `root_switch_epoch`, which this CPU raises at every root switch it begins. The scheduler answers `current_thread_on`, `scheduler_state` and `has_reschedule_request_on` under its own lock. A Stop is one atomic mailbox read (`idle::current_stop_requested`).
3. *Every change of a mapping record goes through five functions* of `AddressRegionObjectAuthority` (`region_mut_for_operation`, `region_mut_for_quiesced_teardown`, `region_mut_for_teardown`, `retire_exited_root`, `retire_quiesced_root`; about 23 uses outside tests; a sixth, `region_mut_for_live_process`, is built only for tests), and every Stop is published through one (`idle.rs`, the wrapper of `publish_stop`).

What has no T-free form is admission: usage and limits live in the registry and the task authority. The design does not move them. It admits ahead.

**The parts**, in build order. Parts e1 to e3 are each built, booted and kept only if the first touch is faster by measured time, one job and three.

**Part e1: one walk and one write for a leaf whose tables exist.** A served touch builds the journal twice and walks the tables three times (`touch_table_cost` in the lookup, then `present_leaf_matches` and `map_page` in `publish_touched_leaf`), stages a plan, re-reads every entry and writes one. The journal exists to make a change of several entries all-or-nothing; a leaf written into an existing page table is one store and has nothing to undo.

- `X86AddressSpacePublisher` gains `touch_leaf(mapping, address) -> TouchedLeaf`, with `TouchedLeaf::{Published, AlreadyPresent, MissingTables(n)}`. It makes one walk from the root through `target.read_entry` and:
  - validates the mapping as `publish_touched_leaf` does (`validate_mapping_batch`, the address inside the mapping, `page_descriptor`: on demand, with a committed frame);
  - authenticates every table on the path exactly as the journal does for a present path (`validate_present_path`: each table frame is this root's own table, at its level and under its parent), and decodes each intermediate entry with `decode_intermediate_any`;
  - returns `MissingTables(n)` when the PDPT, PD or PT is absent (n as `touch_table_cost` counts), or when an ancestor lacks the user bit a user leaf needs: those go to the journal as today;
  - authorises the frame as `authorize_leaf` does (`check_leaf`: the frame is the page of this backing at this offset);
  - for an empty leaf, writes the entry `map_page` would write, bit for bit, through `target.apply` with one write and no invalidation, and does whatever role bookkeeping the journal's `publish` does for one new leaf; for a leaf that is exactly that entry apart from accessed and dirty, returns `AlreadyPresent`; for any other present leaf, `FrameMismatch`.
- `serve_user_page_fault` calls `touch_leaf` where it calls `touch_table_cost`, before admission. `MissingTables(n)` continues as today with n. For `Published` after a commit, the order becomes: walk without writing, admit, commit, write. So `touch_leaf` is two calls on one walk's result: `find_touched_leaf` returns the leaf's place or `MissingTables`, and `write_touched_leaf` consumes it under the same P guard.
- *Before changing anything the worker lists every check and every role write the journal makes on this path* (`OwnedPageTableJournal::new`, `read_entry`, `validate_present_path`, `authorize_leaf`, `map_page`'s plan and assertions, `commit`, `publish`), and for each says where `touch_leaf` makes it or why one store does not need it. The list goes in the record and is what the security review reads first.
- *Host tests* (`journal/on_demand_tests.rs`): every case run through the journal path and through `touch_leaf`, with the entry values compared bit for bit: empty leaf; the same leaf present; another frame or other permissions present; a table missing at each of three levels; a path through a table that is not this root's; an ancestor without the user bit; a frame that is not the backing's page; read-only, writable and executable mappings.
- *This is a second writer of page-table entries beside the journal, so it is Mike's decision* (below), and it gets the security review before it merges.

**Part e2: the return validated in the serve's P hold.** The serve's `FaultPass` closure calls `authorize_timer_return`, which takes P a second time and builds a second session. The serve's session already selects the Process for return validation (`select_process_for_return_validation`), and it wraps the same `LiveProcessAddressSpace` as `ReturnValidationSession`, whose `UserReturnMappingValidation` it gains. The frame's `validate_and_sanitize` runs against that session before the serve's P guard is dropped, with the same `OnDemandReturn` wrapper and the same identity checks; the outcome and the reschedule read are as now. No check is removed. One P acquisition and one session fewer a fault.

**Part e3: a fault under P alone, inside a window admitted ahead.**

*The window.* The paging authority (P's value) gains one slot per CPU:

```rust
struct FaultWindow {
    thread: ThreadKey,          // the Thread it was opened for
    root_epoch: u64,            // this CPU's root_switch_epoch then
    root: UserCopyRoot,         // the root identity, copied as a guard-free usercopy copies it
    mapping: Mapping,           // the mapping record, copied (it is Copy)
    object: ObjectId,           // the MemoryObject the mapping maps
    credit: u64,                // frames charged to `object` and not yet committed
}
```

*The one invariant of the charge:* an object's page weight is the frames committed for it plus the credit of every window that names it. A window's credit is created and destroyed only under T and P together, with the registry changed in the same hold; under P alone it only falls, by exactly the frames a commit took. Every existing writer of a weight is relative (`record_charged_pages` adds, the release paths subtract what they freed), so a weight above the committed frames breaks none of them. `FAULT_WINDOW_FRAMES` is 64: T is taken once in about 64 touches, and a group's usage can stand above its committed frames by at most 64 frames for each CPU.

*Opening* (under T and P, at the end of a slow serve whose outcome is `Served` or `AlreadyPresent`). This CPU's old window is closed. If the mapping has pages after this one, `min(64, those pages)` frames are admitted against the object (`admit_charged_pages_together` with no table charge) and recorded (`record_charged_pages`); a window is stored only if that admission succeeds. A window for the same mapping and Thread is topped up by the difference instead.

*Closing* (under T and P). The window is taken out of its slot and its credit is subtracted from the object's weight with the checked arithmetic of the release paths; an object that is not live there is a broken invariant and panics.
- `close_fault_windows(address_space)` closes every CPU's window whose mapping is in that address space and returns `WindowsClosed(address_space)`, a value with a private constructor that is neither `Copy` nor `Clone`.
- The five functions of fact 3 each take a `WindowsClosed` by value and assert it names their address space. So no mapping record changes, and no root is retired, while a window copied from it exists; and no window is opened again before the hold ends, because opening needs T. A stepped call closes again in each hold. *Before building, the worker confirms that nothing else hands out a mutable mapping record* (the adapter's `record_mut` is private) and lists the uses; a use that cannot close first stops the build and comes back.
- A quota refusal anywhere (`memory_object_create`, the commit step, the slow serve) first closes every window and admits once more, so credit is never the reason a group is refused. The owed rule of §13.12 is asked after that.
- The power-off check and a TaskGroup's end compare usage with the scan as now; both count the weight, credit included.

*The barrier.* A hold that publishes a Stop to another CPU locks and unlocks P once after the publication, before it reads or changes anything in P's value and before it ends (in the one wrapper of fact 3). A fast serve checks its Stop mailbox under P. So once the publishing hold has passed the barrier, the stopped CPU makes no fast serve until it has taken the Stop: either its serve ended before the barrier, or it sees the Stop. *The worker lists every other place where one CPU changes another CPU's scheduler-current or its Thread's scheduler state without a Stop* (the `TerminalCurrent` case of the safe point is one consumer), and each gets the same barrier.

*The fast serve* (`serve_user_page_fault_fast(cr2, error, frame) -> Option<FaultPass>` on the facade, a new trait method whose default is `None`). The gate calls it first in each pass, after its Stop poll; `None` means "take the serve under T", which is today's path unchanged. In one hold of P taken through `guard_free_access`:
1. This CPU's window exists; `physically_executing.thread` is its Thread and `root_switch_epoch` its epoch.
2. The scheduler runs that Thread on this CPU, its state is `Running`, and no reschedule is requested for this CPU; no Stop is requested; on the BSP no timer expiry is pending.
3. The address is in the window's mapping, and the access is one its protection allows (the slow serve's two tests).
4. `find_touched_leaf` (part e1) finds the leaf's place: `MissingTables` declines.
5. The page's commit cost is at most the credit: more declines. A cost of zero commits nothing.
6. `commit_on_demand_page`; a refusal declines. The credit falls by the frames taken.
7. `write_touched_leaf`.
8. The frame is validated as in part e2, through present leaves only: an address that would need the on-demand allowance declines. After step 7 a decline is still correct: the serve under T finds the leaf present and authorises the return as today.
9. `Served` (or `AlreadyPresent`), authorised, with no reschedule.

A decline changes nothing before step 6. The fast serve takes no owed step, drains nothing and produces no release, so no hold-end rule applies to it; the BSP's wake of §10.19 is what steps owed work while a program only touches.

*Why each T-held fact may be read from the window.* The mapping record: no record of that address space changes while the window exists (`WindowsClosed`). The object and its backing: a mapping holds its object, and the backing's index is P's. The Thread's Process: a Thread never changes Process, and the root it runs on is this CPU's, changed only by this CPU (`root_switch_epoch`). That the Thread still runs here: asked of the scheduler under P, with the barrier closing the gap after the answer. The charge: admitted when the window was opened.

*What it does not touch.* The slow serve, the fill-in, `memory_object_commit` and every other caller are as they are, apart from part e1's leaf. Empty to present needs no shootdown and changes no pinned translation, as now.

*Host tests.* The window and the fast serve's decisions live in a module the host builds (`activation/fault_window.rs`), generic over a small trait for the paging calls it makes. Tests: a hit; each decline of steps 1 to 6 and 8, each leaving the window and the credit as they were; credit falling by the frames a commit took, index nodes included; opening, topping up and closing with the weight compared after each; `WindowsClosed` refused for another address space; a refusal closing every window before it is returned; and a randomised run of opens, fast serves, closes and decommits that checks the invariant of the charge after every operation.

*Report lines.* `fault-passes` gains `fast=<n>`. New: `fault-windows opened= closed= declined-identity= declined-mapping= declined-tables= declined-credit= declined-memory= declined-return=`, and `p-lock cpu= source=<fault|usercopy|runtime> count= waited= wait-us= held-us=`, P's timing as T's is taken. Wyrmroot's check prints them and requires that at least half of the first boot's served faults were fast.

*What it should and should not be expected to do.* T leaves the common fault. P does not: three jobs then serialise on P for the commit, the leaf and the frame's validation, which is why e1 and e2 come first. If the `p-lock` line then shows three jobs waiting for P, the next candidates are §13.7's (frames ready per CPU, zeroing outside P), designed from that line. Nothing here is promised a number.

*Not chosen.* (a) Two short holds of T around a P-only middle, as family A's usercopy does: two acquisitions of T a fault, still bound by T. (b) A lock per address space in place of T for the mapping: admission would still need T. (c) Usage counters as atomics, admitted without T: it reopens step 2 part a's design and its check; it stays a candidate if the window's 64 frames ever matter.

**Part e4: host tests of the fill-in and the commit step** (§9's row, carried by §13.8). After e3, the loop of `fill_in_user_range` and the decision of `commit_on_demand_step` (`CommitStep::{Done, More, Owed}`) move behind the runtime trait as the gate's did, and are tested on the host for the three cases §9 names: a spurious fault (the leaf already present), a table refusal, and BSP timer expiries arriving during a long fill-in. No behaviour changes.

**Security review.** Parts e1 and e3 change what authenticates a page-table write and what a CPU may change without T. Each is reviewed by the coordinator before its merge, on the exact lane revision, against: the worker's list of journal checks (e1); the invariant of the charge, the `WindowsClosed` sites, the barrier sites and the nine steps (e3). A Critical or High finding blocks the merge; a Medium is fixed.

**Decisions this asks of Mike.**
1. Approve part e1: a second writer of a page-table entry beside the journal, for the one case of a leaf whose tables exist, making the journal's checks for that case.
2. Approve part e2.
3. Approve part e3, which includes two things that are yours to decide: a group's usage may stand above its committed frames by up to 64 frames for each CPU (returned before any refusal), and a fault inside its window runs with P alone, so it takes no owed step. The alternative is to stop after e1 and e2 and accept that three jobs stay bound by T, with a shorter hold.
4. Approve part e4 after e3, or by itself if e3 is not built.

**Mike, 2026-11-18: "Approve all four."** Built in order: e1 and e2 in one lane, each its own commit and each timed by itself; e1's security review before its merge; then e3 with its Wyrmroot side and its review; then e4.

### 13.17 Step 3 part e as built and measured (2026-11-18)

Built by Opus workers from §13.16 and the coordinator's briefs; reviewed (the security review included), checked and booted by the coordinator. Every commit is signed.

| | Deepwyrm | Wyrmroot |
|---|---|---|
| Part e1 (and e2, built and reverted) | `0be5647` (`41bb6d2`, `9acf9c7`, `9d652e8`, `bf9fea4`) | |
| Part e3 | `588700a` (`291269d`, `217d283`, `80307cd`, `18715c5`, `4f48de9`, `e3a0550`, `1501583`) | `8aaf00e` (`36f2264`, `3b2105b`) |
| Part e4 | `bdab2a2` (`9bfe021`, `c88f6ef`) | |

**The numbers.** As in §13.15: KVM on the development host, `touch-loop 64 20`, median nanoseconds a page, one value a boot, the builds of one run booted interleaved. Run 7 waited for a quiet host (a load average under 2).

| Run | Build | One job, one CPU | One job, four CPUs | Three jobs at once, each |
|---|---|---|---|---|
| 6 | before part e (`0cfb51b`) | 2,399, 2,383, 2,390, 3,281 | 2,092, 2,042, 2,493, 2,813 | 7,018, 7,076, 7,521, 10,922 |
| 6 | e1 (`41bb6d2`) | 1,788, 1,775, 1,801, 2,428 | 1,465, 1,457, 1,465, 1,554 | 5,502, 5,304, 5,235, 5,211 |
| 6 | e1 and e2 (`9acf9c7`) | 1,792, 1,814, 1,888, 1,827 | 1,498, 1,638, 1,518, 1,799 | 5,146, 5,477, 5,670, 5,541 |
| 6 | e1, e2 and the reservation (`9d652e8`) | 2,492, 1,823, 1,811, 1,806 | 2,057, 1,507, 1,478, 1,822 | 5,365, 5,393, 5,316, 5,209 |
| 7 | e1 with the reservation, merged (`0be5647`) | 1,813, 1,700, 1,720, 1,701 | 1,514, 1,373, 1,696, 1,691 | 5,258, 4,764, 5,037, 5,054 |
| 7 | e3 (`1501583`, Wyrmroot `3b2105b`) | 1,293, 1,175, 1,171, 1,177 | 1,316, 1,161, 1,182, 1,164 | 4,528, 4,000, 3,889, 4,496 |

One job's first touch is now about 1.2 µs on one CPU and on four, against 2.4 and 2.1 to 2.4 before part e and 15.2 and 13.8 at step 1. Each of three jobs touches a page every 3.9 to 4.5 µs against 7.9.

**Part e1** (`41bb6d2`, `9d652e8`). `X86AddressSpacePublisher` gains `find_touched_leaf`, `commit_on_demand_page` and `write_touched_leaf` (the design's `touch_leaf`, as its two calls on one walk's result, with the commit between them); the served fault uses them where the tables exist and the journal otherwise.
- *What the review found.* The first build wrote the leaf without the reservation the journal path takes on its page: against pins, a mutation in progress and a teardown reservation. `9d652e8` adds it; the tables part of a fault is about 180 ns with it and 150 without, against 770 before.
- *Measured* (run 6): every e1 boot is faster than every boot before it, one job and three. In the kernel a fault on one CPU fell from about 2,070 ns to 1,480 (tables 767 to 150).
- Checked on `bf9fea4` with Wyrmroot `038d8c2`: fmt, clippy (236 / 86), kernel-check, 1,583 host tests; `dev-boot --check --sdk` plain, `--smp`, `--kvm` twice and `--kvm --smp` three times; `records-dropped=0` and `mismatches=0` in every boot. Security review by reading at `9d652e8`: no Critical, High or Medium finding.

**Part e2** (`9acf9c7`): built as designed, timed by itself and not kept. It was not faster than e1 (run 6): one job on one CPU 1,792 to 1,888 ns a page against 1,775 to 1,801 (and one e1 boot of 2,428), and the kernel's return part 511 to 527 ns against 521 to 526. Reverted in the lane (`bf9fea4`). The serve under T still takes P a second time for the return; the fast serve of e3 validates the return in its one hold of P.

**Part e3** (§13.16). Built as designed, with these differences:
- *The window* also carries the Thread's Process, copied under T at opening. The table is `FaultWindows<R, CPUS>` in P's value (`memory/address_region/fault_window.rs`); the fast serve's decision is `serve_fast` over the `FastServePaging` and `FastLeaf` traits (`activation/fault_window.rs`).
- *Fact 3's functions.* Three change a mapping record or retire a root in a production build (`region_mut_for_operation`, `region_mut_for_quiesced_teardown`, `retire_quiesced_root`); `region_mut_for_teardown`, `retire_exited_root` and `region_mut_for_live_process` are built only for tests. All six take a `WindowsClosed` by value and assert its address space.
- *The barrier.* A Stop is published from two loops of the runtime, not one wrapper; `stop_barrier` (lock and unlock P) follows each, on the only path out of it.
- *Who opens a window.* Only the gate's serve under T. A fill-in's serve opens none; it closes every window before it returns a quota refusal, as the others do.
- *Before a quota refusal* at each of the four admission sites (create's first and final hold, the commit step, the serve under T): every window is closed and the request admitted once more, when closing closed anything. The owed rule is asked after that.
- *Reported usage leaves the credit out.* The design did not say what `object_get_info` reports. As built a program sees an object's committed frames, never the credit: the query takes P, reads the windows and subtracts (`usage_without_credit`). Mike was told on 2026-11-18.
- *The scheduler's answer* to step 2 is one call, `runs_undisturbed_on(cpu, thread)`: this CPU's running claim is that Thread and no reschedule is requested for the CPU.
- *The declines.* Seven, not six: `leaf` is a leaf found present with another frame or other permissions. A publisher that refuses the window's root counts as `identity`; a cost that cannot be asked as `credit`.
- *Report lines.* `faults-fast served= total-us= longest-us= check-us= commit-us= tables-us= return-us=`; `fault-passes` gains `fast=`; `fault-windows opened= closed=`; `fault-declines identity= mapping= tables= credit= memory= leaf= return=` (its own line because one record holds 192 bytes); `p-lock cpu= source=<fault|usercopy|runtime> count= waited= wait-us= held-us=`. A host test holds the two window lines inside a record for counters of up to seventeen digits.
- *Wyrmroot.* The check requires `faults-fast`, `fault-windows` and `fault-declines` in both boots, prints the fast serve's mean beside the serve under T, and fails when fewer than half of the served fault passes were fast.
- *Host tests* as §13.16 lists them, the randomised run with a fixed seed.

*Measured* (run 7). Every e3 boot is faster than every boot of `0be5647`, in all three columns.
- About 98 in 100 first touches take the fast serve (559,845 to 559,931 of 569,254 for one job). In the kernel it is 934 to 1,011 ns: check 178 to 184, commit 336 to 398, tables 141 to 146, return 277 to 282. The serve under T was 1,458 to 1,525 ns on one CPU.
- The other 2 in 100 are served under T at 2.2 to 2.8 µs each. Nearly all are a window run out of credit (one touch in 64), and that serve opens the next window.
- *Three jobs are now bound by P.* A fast serve is then 3,239 to 3,435 ns, of which 2,344 to 2,537 is the check, in which P is taken. In one boot the three busy CPUs each took P for a fault 394,000 to 516,000 times, waited in 80 to 99 of 100 of them for 2.2 to 2.8 µs a wait, and held it about 1.0 µs. The three together touch a page every 1.3 to 1.5 µs, still not more than one job's 1.2.
- Not measured: whether P's order of service matters here (it is a test-and-set lock, not a fair one).

*Security review* (the coordinator, by reading, at `1501583` with Wyrmroot `3b2105b`): no Critical, High or Medium finding. Read against §13.16's list: credit is created and destroyed only under T and P, and spent under P alone; every function that changes a mapping record or retires a root consumes a `WindowsClosed`; an object stays live while a mapping holds it, so closing never meets a dead object; the page-quota admission sites are the four above and each closes before it refuses; the fast serve declines on any stale state and never panics on one; its return validation goes through present leaves only; both barriers follow their publication on the only path.

*Checked* on `1501583` with Wyrmroot `3b2105b`: fmt, clippy (236 / 86), kernel-check, 1,611 host tests; Wyrmroot fmt, clippy, unit and `xtask` tests; `dev-boot --check --sdk` plain, `--icount`, `--smp --icount`, `--kvm` 6 of 6 and `--kvm --smp` 7 of 7; `records-dropped=0` and `mismatches=0` in every boot.

**`--smp` without KVM fails on a loaded host, with and without e3.** While other work loaded the development host (a load average of 4 to 28), `dev-boot --check --smp` without `--kvm` and without `--icount` passed 5 boots of 10 for the e3 pair and 7 of 10 for `0be5647`, booted interleaved. On a quiet host both pass.
- Main's three failures stalled before the first shell prompt. Of e3's five, two stalled there too and three failed later: two at the shell's one-second control timeout (`unavailable: memory`), and one where `wait` answered `foreign` for a job. The stalls and the two timeouts ended with all four CPUs halted; the `foreign` boot did not (corrected in §13.19, which decodes each; the merge message of `588700a` says all did).
- The kernel's lock lines show no starvation: in the boots that passed, the longest wait for T and its longest hold are about 36 ms.
- The counts are too small to call e3 worse. In the same boots three jobs at once were faster with e3 (37,300 and 38,700 ns a page against 45,800 and 48,400 on a quieter host; about 62,000 against 91,400 and 98,800 under load).
- *A reading, not proven:* without KVM and without `--icount` the guest's clock is the host's wall clock, so on a starved host userspace deadlines expire and the system winds down idle. The failing steps were not decoded. Evidence: `.tmp/dev-boot/1795044512391245005`, `1795045396912737152`, `1795045622975144886`, `1795045861380830099`, `1795046268701112557`, `1795046734075059653`, `1795046824894682158`, `1795048686357322899`.
- Scheduled in §13.8.

**Part e4** (`9bfe021`, `c88f6ef`). The fill-in's loops and the commit step's decision are host-built in `kernel/src/syscall/fill_in.rs`, each over a small trait the live runtime implements with the calls that were there:
- `fill_in_range`, one hold of a fill-in, over `FillInHold` (the timer expiries, whether a page is on demand, the serve, the owed step);
- `fill_in_buffers`, the buffers over step safe points, over `FillInRuntime`, ending `Stopped`, `Parked { index, next }`, `Failed(status)` or `Done { stepped }`;
- `commit_step`, over `CommitStepHold` (cost, admission, closing the windows, the two owed questions, the commit, the record); `CommitStep` moved there.
- *Tests.* 21 over models. §9's three: a spurious fault (a leaf already present is passed over); a table refusal (`NO_MEMORY`, owed and not owed); BSP timer expiries during a long fill-in, checked hold by hold (every hold drains before it serves, a yielding hold drains and serves nothing), and the same fill-in on another CPU. Also: a parked call resumes at the first page no hold served, for each safe point it can park at; the bisection fills the quota exactly in at most ten admissions for a 512-page step; a frame refused mid-step keeps what was taken.
- *Where the build differs.* `FillInRuntime::step` takes a `FillInStep` value, not a closure over an associated hold type: that form does not compile for the facade.
- *No behaviour changes, with three notes.* The mark that keeps a fill-in's serves untimed is written once a call or resume, not once a hold; only the fault gate sets it, and no fault enters on that CPU inside the call. A refused commit step asks the step's cost once more before it answers that a teardown is owed. The commit step's report sample ends after the `NO_MEMORY` owed question, with P still held.
- *What host tests do not reach:* the live implementations of the three traits, `at_step_safe_point`, the mapping of a frame error to `NO_MEMORY` or `BAD_STATE`, and `run_fill_in`'s parking and its `dma_map` loop. They are target-only; the boots run them.
- Checked on `c88f6ef` with Wyrmroot `8aaf00e`: fmt, clippy (236 / 86), kernel-check, 1,632 host tests; `dev-boot --check --sdk` plain, `--smp`, `--kvm` 6 of 6 and `--kvm --smp` 6 of 6; `records-dropped=0` and `mismatches=0` in every boot. Timed against `588700a` in four interleaved KVM rounds, a commit step of 512 pages takes 12,485 to 13,532 ns with e4 and 12,671 to 13,119 without on one CPU, and 26,147 to 29,259 against 26,431 to 29,093 on four: no difference.

**Lanes.** `m8-touch-leaf`, `m8-fault-window`, `m8-fault-window-check` and `m8-fill-in-tests` are merged and retired.

**Next.** Three jobs at once wait for P, as §13.16 said they might. The candidates are §13.7's (frames ready per CPU, zeroing outside P), to be designed from the `p-lock` and `faults-fast` lines and brought to Mike as a design. Then the carried items of §13.8 and M8's exit.

### 13.18 Step 3 after part e: what a first touch holds P for, and three ways on (2026-11-18; decided by Mike the same day: B then A, and C as stage M8b)

Read at Deepwyrm `50473f1`, which with Wyrmroot `8aaf00e` was pushed on 2026-11-18. The numbers are run 7's (§13.17) unless said.

**The hold is the whole serve.** One job's first touch is 1,161 to 1,316 ns as the program sees it. The fast serve is 934 to 1,011 ns of that in the kernel, and P is held for 1,009 to 1,018 ns a fault (`p-lock source=fault`, held time over count, the four three-job boots). What is outside P is the exception's entry and exit, the gate and the program: about 200 ns.

So three jobs cannot together touch more than one page for each hold of about 1.0 µs, whatever else is done. They touch one every 1.3 to 1.5 µs.

**Who holds P in a three-job boot** (the totals over four CPUs of the second boot, which runs the three jobs; four boots):

| Source | Acquisitions | Held, total | Held, each | Waited, total |
|---|---|---|---|---|
| A fault (the fast serve) | 1.29 to 1.43 million | 1.32 to 1.44 s | 1,009 to 1,018 ns | 2.88 to 3.14 s |
| The runtime (a call under T) | 244,000 to 260,000 | 0.84 to 0.91 s | 3.3 to 3.6 µs | 0.23 to 0.24 s |
| A usercopy | 16,300 to 16,700 | 0.02 s | 1.2 µs | 0.02 s |

Faults hold P for about three fifths of its held time and calls under T for two fifths; which calls those are is not broken down. A fault waits 2.1 to 2.3 µs for P on average (2.5 to 2.6 when it waits at all): about two other holds.

**What the hold does**, by reading `serve_fast` and what it calls. The times are one job's.

| Part | ns | What runs under P |
|---|---|---|
| check | 178 to 184 | P is taken. The window. A session for the window's root (`try_usercopy_process_address_space`). The scheduler's lock (`runs_undisturbed_on`), the Stop mailbox, and on the BSP the expiries' lock |
| commit | 336 to 398 | A publisher. `find_touched_leaf`: three table entries read, each table authenticated in the role table. The backing's index walked for the cost, and walked again for the commit. One frame from the allocator, zeroed, its role record written, its index entry linked |
| tables | 141 to 146 | The mapping validated, the root's identity again, the index walked a third time for the frame (`page_descriptor`, `resolve_at`), the leaf read, a mutation span over the page, one store |
| return | 277 to 282 | The credit spent. RIP and RSP each walked through the tables (`validate_and_sanitize`) |

No part is most of it. The hold is many small checks, each of which the reviews of e1 and e3 rest on.

**Zeroing is not it.** §13.7's two candidates for P were zeroing outside the lock and frames kept ready for each CPU. Measured on the development host with the kernel's own instruction (`rep stosq` of 512 words; a host program, not the guest): 29 ns a page over 4 MiB, 36 ns over 64 MiB, 157 ns over 448 MiB, which no longer fits the cache. `touch-loop 64` reuses 64 MiB of frames, so zeroing is about 36 of the hold's 1,000 ns. Neither candidate is proposed: they could take about 36 ns out of the hold for this probe, and about 157 ns for a job whose frames do not fit the cache.

**Three ways on.**

*A. Stop step 3 here.* §2's goal for M8 is met: a first touch no longer serialises every CPU on T, and it fell from 15.2 µs to 1.2 for one job and from 32 to 36 µs to 3.9 to 4.5 for each of three. What remains is that three jobs together are no faster than one, bound by P. M8 goes on to its carried items (§13.8) and its exit, and P's scope becomes a stage of its own, named and ordered by Mike.

*B. Part f1: two index walks fewer in the hold.* A finished small part, kept only if faster by measured time.
- `commit_on_demand_page_within(backing, page, limit)` on the role manager and the publisher: one walk; a page already committed returns its frame and zero frames; a page whose frames would exceed `limit` returns "over" and takes nothing; else the commit as today. `serve_fast`'s steps 5 and 6 become one call with the window's credit as the limit; "over" is `declined-credit` and a refusal `declined-memory`, as now.
- `write_touched_leaf` takes the commit's result (the frame, tied to the publisher's borrow as `TouchedLeafPlace` is) and does not resolve the page again. Before changing it the worker lists every check `page_descriptor` and `resolve_at` make for an on-demand backing and says where each is still made; that list is what the security review reads.
- The serve under T keeps its own order (cost, admission, commit, leaf) and only loses the third walk.
- What it is worth is not measured: at most the cost of two walks in a hold of about 1,000 ns. It changes part e1's reviewed writer, so it is reviewed again before it merges.

*C. Part f2: fast serves share P.* The structural answer, outlined, not specified.
- P becomes a reader-writer lock. A fast serve takes it shared, with a lock of its own address space; every other holder takes it exclusively, as today.
- Under a shared hold a fast serve may write only what no other fast serve can reach: its CPU's window; frames taken for its CPU ahead, with their role records, when the window is opened under T and P (so it calls neither the allocator nor the role table's slot allocation); its backing's index; its address space's tables. Two fast serves then meet only in one address space (its lock) or one backing mapped twice (a lock for the backing, or a decline).
- What it costs: the role manager's `&mut self` no longer proves exclusion on this path, so the records a shared holder writes need interior mutability with a written ownership argument (new `unsafe`); a rule so exclusive holders are not starved; ready frames given back before any `NO_MEMORY` refusal, as windows are closed before a quota refusal; and the reviews of e1 and e3 made again on the new shape.
- What it cannot do: the calls under T hold P exclusively for two fifths of its held time in these boots, and a fault still waits for them.
- A full design needs the role manager, the journal's target and the usercopy sessions read for every place that assumes exclusion. It is days of design and review, not a part.

*Not proposed.* Serving the pages after a touch in the same hold (it commits pages no one touched, which changes what on-demand means and what a group is charged). Leaving out the return's validation for a fault's unchanged frame (every return to a program is validated today; that is a kernel rule, and 280 ns).

**Recommendation.** A, with B if Mike wants the small gain measured. C is real work with a real prize, but it is a redesign of what P guards and belongs in a stage of its own, after M8's carried items and exit, where it can be read and reviewed as one thing.

**Decisions this asks of Mike.**
1. A, B then A, or C now.
2. If C is not built now: the stage it goes in (a new stage after M8, before or after M9).

**Mike, 2026-11-18: "B then A"; and for C, "New stage after M8, before M9".** C is stage M8b (§2).

**Part f1 as built** (Deepwyrm `124da00`: `176da14`, `8786c90`). Built by an Opus worker as designed above; reviewed (the security review included), checked and booted by the coordinator.
- `commit_on_demand_page_within` on the role manager; `commit_touched_page` on the publisher, which records the frame in the leaf's place; `write_touched_leaf` uses that frame and resolves the page itself only when no commit went through the place (the serve under T with a cost of zero). The publisher's `on_demand_commit_cost` is gone, and its `commit_on_demand_page` is built only for the tests that compare the two paths.
- *Where the build differs.* `commit_touched_page` refuses an address outside its mapping and an object offset that is not a page's before it takes a frame; before, only the write refused them, after the commit. In the fast serve a commit that fails for a reason other than a frame (an invariant or a spent generation) now counts as `declined-credit`, not `declined-memory`; both take nothing.
- *Security review* (by reading at `8786c90`): no Critical, High or Medium finding. The worker listed sixteen checks that `page_descriptor`, `resolve_at`, `index_resolve_at`, `index_entry` and `is_on_demand` make for an on-demand backing; each is made by the commit's walk (`RootUse::OnDemand`, which is stricter than the resolve's `Live`), by `commit_touched_page` or by the write. Nothing changes the index between the commit and the write: the publisher holds the role manager's only borrow, and the place cannot be written by another publisher.
- *Measured*, in the kernel's own stamps under KVM and not interleaved: the leaf's part of a fast serve is 91 to 140 ns in four boots (91 in the one taken on a quiet host) against 143 to 147 in eight boots before: about 50 ns of a first touch of about 1,000. The commit's part, where the other walk was, shows nothing outside the noise between boots, and neither does the program's median (1,159 ns in the quiet boot against 1,161 to 1,316).
- *How it was kept.* The design said "kept only if faster by measured time", meaning an interleaved run on a quiet host. Mike, when the host stayed loaded: a gain small enough to disappear in system noise is not worth measuring; and on the numbers above, "Merge it". No interleaved run was made.
- Checked on `8786c90` with Wyrmroot `8aaf00e`: fmt, clippy (236 / 86), kernel-check, 1,642 host tests; `dev-boot --check --sdk` plain, `--smp`, `--kvm` twice and `--kvm --smp` twice; `records-dropped=0` and `mismatches=0` in every boot. Lane `m8-one-walk` is merged and retired.

**Step 3 is closed** (option A). M8 goes on to its carried items (§13.8) and its exit.

### 13.19 Step 4: two carried items, designed (2026-11-18; item 1 approved, built and merged the same day; item 2 closed by Mike without a build)

Read at Deepwyrm `4b5c076` and Wyrmroot `8aaf00e`.

**Item 1: an owed backing holds a reservation slot** (§9's row, §13.8).

*What the code does.* The registry has 64 reservation slots (`RESERVATION_THREADS`). A Thread holds one from its create's first hold to its last. When an eager create whose backing is indexed is abandoned (a step failed, the Thread ended, or the adapter rolled back), the slot passes to the owed backing and is held until the owed finalize steps have freed it (`rekey_reservation_to_owed_backing`, `reserve_owed_backing_pages`, `release_owed_backings`). A create whose first hold finds no slot free is not reserved and fails in the adapter with `NO_RESOURCES` (`deferred_first_hold`: `reserve` is false, the quota allows, so `create_refusal_owed` is false). Wyrmroot's jobs end on a refused create.

*What is wrong with that.* The refusal is not the caller's: its quota admits the create, and the slots come back as soon as the owed steps run. It is the one refusal left that owed work would cure (§13.15 said so).

*The design: wait, as §13.12 part b waits.* A create that finds no slot free while at least one slot is held by an owed backing takes the hold's owed step and is taken again at its next step safe point: `FirstHold::Owed`, the path a quota refusal owed work could admit already takes, parked as `ParkedCall::Admission` when its quantum ends.
- The rule is one host-built function beside `memory_object_refusal_owed` in `syscall/adapters.rs`: `memory_object_slot_owed(registry, tasks, process, pages)` is true when the quota admits the create, no reservation slot is free, and an owed backing holds one. The registry gains `reservation_slot_free()` and `owed_backing_reservations()`.
- `deferred_first_hold` asks it after `create_refusal_owed`. Nothing else changes: the final hold already holds its slot, and the two abandon paths already have theirs.
- *Why not a bound for each TaskGroup,* which is what §13.8's row names. A bound on owed backings alone does not hold: the Threads of one group can each start a create while the group is under its bound and abandon them together. A bound that holds must count creates in flight too, which limits how many Threads of a job may be in a create at once: a new limit programs can see, for a case the wait already makes harmless. With the wait, what a job can do to others by abandoning creates is delay them by the owed steps of frames charged to its own quota, and every waiting hold takes one of those steps.
- *What stays.* Every slot held by Threads' creates in flight and none by an owed backing is still `NO_RESOURCES`; with 64 slots and no more Threads than that it does not happen. Owed backings are freed after owed objects, so the wait is bounded by all owed finalization, as a quota wait is.
- *Tests (host).* The rule: every slot held by owed backings is owed; 63 owed and one Thread is owed; all 64 by Threads is not; a free slot is not; a quota that refuses is not (the quota's rule decides it). The registry: a slot is free again when an owed backing's reservation ends, and the same create then reserves. The live change is five lines and has no host harness; the boots run it without reaching it, since no boot fills the slots. No guest probe is proposed: filling 64 slots needs 64 abandoned creates in fragmented memory inside one drain.

**Item 2: `dev-boot --check --smp` without KVM fails on a loaded host** (§13.17).

*The kept evidence, decoded.* Nine failed boots: six of the e3 pair (five in the comparison of §13.17 and one in its verification before) and three of `0be5647`.
- *Five stalled before the first prompt* (two e3, three main). In the four whose evidence was kept, all four CPUs were halted and the log had been silent for 124 to 186 s when the harness gave up. Where services exited with a failure, the steps are, by the shared service library's numbering: uart16550d 26 (its controller closed the control channel while it waited, without a deadline, for its interrupt stage) and 24 (its send on that channel failed); blockmgr 42 and ext4d 42 (the wait for a service to be published ended: closed or its deadline), blockmgr 57 (a connect was answered with something other than CONNECTED) and 61 (a send to the block service failed). Each is a peer going away. The first process to give up is not named: the kernel's `retired` line carries no name, and the userspace console is one of the services that died.
- *Two failed in the shell with `unavailable: memory`* (e3): wyrmsh's one-second control deadline (`STATUS_TIMEOUT_NS`, `InspectionTimeout`). All four CPUs were halted when the state was taken.
- *Two failed with `wait job=<n> status=foreign`* (e3), and neither was a stall: jobs were running. In one, the three-at-once phase, the background `touch-loop 64 64` had already finished when the foreground one of 20 rounds did (it was starved: a median of 151,294 ns a page), which the check does not expect; `terminate` then answered `invalid-state` and `wait` answered `foreign` where the check's own comment expects the exit code. In the other, a `churn-map` job was alive (its 262,144 KiB showed in `memory`), `terminate 14` printed no answer at all, and `wait` answered `foreign`. Why the shell answers `foreign` in either case is not decoded (`wyrmsh/src/jobs.rs`: its own table no longer holds the job, or system-init says so).

*What that shows and does not.* Without `--kvm` and without `--icount` the guest's clock is the host's wall clock and its four CPUs are four host threads. The two `unavailable` failures are a one-second wall-clock deadline expiring in a starved guest: that is read from the code. One `foreign` failure is the check's assumption about which job finishes first, broken by starvation, and then the shell's answer; the other starts with a `terminate` that printed nothing. The five early stalls are consistent with a startup deadline expiring and one service's exit taking its peers with it, but which deadline is not shown. Nothing in the nine points at the kernel: no panic, no CPU held in a lock, stalls of the same shape with and without e3, and no failure under `--kvm --smp` or `--smp --icount`, where time is real or the guest's own. The `foreign` answers were seen only with e3 (two boots of eleven against none of ten); both transcripts are explained up to the shell's answer, and that answer is Wyrmroot's.

*Three ways to dispose of it.*
- *a. Take the mode out of routine use.* Four CPUs are checked with `--kvm --smp` (real parallelism) and `--smp --icount` (virtual time). Plain `--smp` stays in the tool and its help says it needs a quiet host. A Wyrmroot text change.
- *b. Name the first failure.* The kernel's `retired` line gains the process's image name, so the next such boot shows who gave up first; then decide. Small; it does not make the mode reliable.
- *c. Find the deadline.* Reproduce on a loaded host (Mike's own load; the coordinator starts no load generators) with b in place, and move that deadline or make it virtual. Open-ended: each fix exposes the next wall-clock deadline.
- *d. The shell's `foreign`.* Read why `wait` answers `foreign` after a `terminate` that answered `invalid-state` or nothing, and make it report the job's result, as the check's comment expects; with a host test of wyrmsh's job table. Small, Wyrmroot only, and useful whatever is decided about the mode.

**Recommendation.** Item 1 as designed. Item 2: a, b and d; c only if a plain `--smp` boot fails on a quiet host.

**Decisions this asks of Mike.**
1. Approve item 1: the wait in place of §13.8's bound for each TaskGroup.
2. Item 2: a, b, c, d, or a combination.
3. The four items §13.8 leaves to M8's exit can be decided now or after these: the `test-support` build (fix and check it, or delete the feature's guest half); a group at its limit waiting out any dead job's teardown (accept, or narrow); the BSP's timer-arm deferrals and the 2.9 s owed-finalization boot (both close on the exit boots' counters unless they show them).

**Mike, 2026-11-18: "Approve both"** (item 1 as designed; item 2 as a, b and d).

**Item 1 as built** (Deepwyrm `5335608`: `54ef96f`). Built by an Opus worker as designed; reviewed, checked and booted by the coordinator.
- `memory_object_slot_owed` in `syscall/adapters.rs`; `reservation_slot_free` and `owed_backing_reservations` on the registry; `create_slot_owed`, asked in `deferred_first_hold` after `create_refusal_owed`.
- *Confirmed by the worker from the code.* The calling Thread holds no reservation when the rule is asked, so "no slot free" is never its own slot. `deferred_first_hold` is the only place a create is refused for a missing slot. Owed backings are freed only when no owed object is left, and a hold takes at most one finalize step, so a waiting hold whose step is already spent frees nothing in that hold, as with a quota wait.
- Checked on `54ef96f` with Wyrmroot `8aaf00e`: fmt, clippy (236 / 86), kernel-check, 1,647 host tests; `dev-boot --check --sdk` plain, `--kvm` and `--kvm --smp`; `records-dropped=0` and `mismatches=0` in each. No boot reaches the rule. Lane `m8-slot-wait` is merged and retired.

**Item 2: closed without a build.** After the approval the coordinator read further and reported that two of its parts were not what §13.19 says above:
- *b cannot be built as written.* The kernel holds no process or image name. A service that exits with a failure already names itself in its status word (`B10C`, `D3A0`, `E470`); the lines without a name are normal exits, which a passing boot prints too; and in one stalled boot nothing had failed at all.
- *d is not small.* In the three-at-once transcript, `spawn` printed job 2's id, `terminate 2` answered `invalid-state` and `wait 2` answered `foreign`. In system-init a deferred launch that fails after its id is handed out frees the job's slot (`abort_launch`, a dozen call sites in `job_dispatch.rs` and `job_launch.rs`), so a later request finds no such job. That is a reading of the code: which launch step failed in those boots is not shown. Reporting such a launch as a result the owner can read is a change to Wyrmroot's job model.

Mike, on being told this and that a still stood: "I'm going to repeat 'im almost in the position of "if the gain is so small it can disappear in system noise then it isnt worth measuring"' on the quiet host bit." The coordinator's reading, said back to him the same day: a failure that only a starved host shows is not worth pursuing, so none of a to d is built, and four CPUs are checked with `--kvm --smp` and `--smp --icount`. That reading stretches his sentence to cover d, whose failed launch was seen only on a starved host; he was told so and can move d to Wyrmroot's own plan.

**What is left of M8:** the four decisions §13.8 leaves to its exit (decided: §13.20).

### 13.20 M8's four exit decisions, and the guest-test stack's removal: design (2026-11-19; built and merged the same day)

**Decided by Mike, 2026-11-19** ("Yes, all four", to the coordinator's four recommendations):

1. *The `test-support` build:* deleted with its tooling, not fixed. The design is below.
2. *A group at its limit waits out any dead job's owed teardown before it is refused* (§13.15, Low): accepted. The wait is bounded by the teardown owed at that moment, and the page fault already behaves this way.
3. *Consecutive deferrals of the BSP's timer arm:* closed. `timer-arm … deferred=0` in each of the 24 four-CPU KVM boots on disk.
4. *The one boot whose finalization stayed owed for 2.9 s:* closed. In the same 24 boots `owed-longest-us finalize` is 34 to 494 ms, median 147 ms.

**What the survey found** (Deepwyrm `b4e583f`, the coordinator, by reading and by building):

- *Nothing can run a guest test.* A selector kernel is built only when `DEEPWYRM_GUEST_TEST_SELECTOR` is set. Wyrmroot's product builder clears it, and nothing in Wyrmroot's or the root's tooling sets it. Deepwyrm's `xtask run`, `gdb` and `test guest` only print a plan ("execution is unavailable"), from a request file nothing produces.
- *No selector kernel compiles.* Built one of each kind for the target (`boot-handoff-pass`, `memory-mapping`, `task-syscall-smoke`, `ipc-blocking-smoke`, `atomic-wait-wake`): all five fail on `step_report.rs` calling `debug::emit_early_record`, as §13.10 found. `memory-mapping` fails a second time in `activation/test_support.rs`, on a borrow part e3 added. `xtask check` builds every selector, so it fails too; the four routine checks do not run it.
- *The host side adds 31 tests, all of the feature itself.* A host test build with a selector lists 1,616 library tests against 1,585 without, the same 31 for each of the five: `test_support::identity` (12), `protocol` (11), `wrcap` (5) and `transport` (3). They were listed, not run. No other host test needs the feature.
- *Of 35 selectors 12 are still marked implemented* (ids 1 to 10, 13 and 16); the other 23 are reserved or were retired on 2026-11-10.
- *The size.* About 13,000 lines: `kernel/src/test_support/` (3,100), `activation/test_support.rs` and its three runtimes (5,400), the timer probes (350), three embedded user programs with their linker scripts (590), about half of the 2,500-line build script, about 110 cfg sites in 17 kernel files, and in xtask the selector rows, the plan commands and the result classifier (about 2,500 with their tests).

So the feature has no host half worth keeping apart from its guest half: the whole feature goes.

**The design.** One lane, built by an Opus worker, reviewed, checked and booted by the coordinator. The production kernel does not change: no line that production compiles is edited except to lose a cfg attribute.

*1. The kernel's sources.*
- The `test-support` feature leaves `kernel/Cargo.toml`. `kernel/src/test_support/`, `arch/x86_64/mm/activation/test_support.rs` with `activation/test_support/`, and `time/live/probes.rs` are deleted.
- Every cfg in `kernel/src` is rewritten with `feature = "test-support"`, `deepwyrm_memory_guest`, `deepwyrm_e7_guest`, `deepwyrm_f9_guest` and `deepwyrm_f12_guest` false. An item whose cfg becomes false is deleted. A `not(…)` of one is dropped from its cfg, and a block that existed only to carry it is unwrapped. `any(test, feature = "test-support")` becomes `test`. A `cfg_attr` that only excused dead code in test images is deleted.
- What that leaves unused is deleted, not excused: an item that only the deleted code called (the production warning gate and host Clippy name them), and an item now `cfg(test)` that only its own tests call, with those tests. No `allow` and no cfg is added.
- `deepwyrm_production_product`, `deepwyrm_dw1e_platform` and `deepwyrm_integrated` are not touched in the sources.

*2. The build script.* It no longer reads `DEEPWYRM_GUEST_TEST_SELECTOR`, `DEEPWYRM_GUEST_TEST_ID` or `CARGO_FEATURE_TEST_SUPPORT`, the guest harness manifest, or `kernel/tests/userspace/`, which is deleted. The E7, F9 and F12 program builders, their ELF and layout checks, the selector parsing and the four guest cfgs go, with their tests in the script and in `kernel/tests/x86_64_entry_contract.rs`. `deepwyrm_production_product` is emitted for every build for the kernel target, which is what "no selector" now means.

*3. The tooling.*
- xtask: `check` keeps its production row and the workspace check and loses the selector rows; `test host` loses its per-selector runs and the `selectors` filter; `kernel-check` loses the selector names and the lists of test-only symbols and byte strings, which name code that no longer exists, and keeps the freestanding check and the stack bound.
- `tools/pinned-cargo` loses its `test-support` and selector admission rules; the host-lane rules that applied "without `test-support`" apply always. `kernel/tests/toolchain_lane_contract.rs` loses the tests of the removed rules.
- `tooling/README.md` loses its selector instructions. Plans and `docs/` are records and are not edited.
- The lint ratchet's rows are lowered where their counts fall, never raised.

*4. The plan commands, as their own commit.* `xtask run --plan`, `gdb --plan`, `test guest --plan` and `guest-result` are deleted with `harness.rs`, `harness/` and `tooling/guest-harness.toml`. They are a wider thing than the feature: they print QEMU command lines for a request file nothing writes, and the canonical QEMU workflow is Wyrmroot's. Mike is told before the merge and can keep `run` and `gdb`; the commit is separate so that it can be left out.

*Not changed.* Wyrmroot: its product builder still clears the two selector variables, which nothing reads now. The always-true `deepwyrm_integrated` cfg (about 150 uses) is a separate cleanup Mike has not been asked about.

*How it is checked.* The four routine checks; `xtask check` and `xtask test host`, which now cost one build each; the production kernel's `.text` compared with the one built from `b4e583f` (a difference is explained or the change is wrong); and `dev-boot --check --sdk` plain, `--kvm` and `--kvm --smp` with Wyrmroot `8aaf00e`. Then M8's exit boots and record.

**As built** (Deepwyrm `5288dba`, 2026-11-19: `3506876`, `c59504c`, `b93c867`, `a37c12c`, `f7938ab`, `a034896`, `e1cf6b6`). Built by an Opus worker from the coordinator's brief and one follow-up; reviewed (the security review of the entry change included), checked and booted by the coordinator. Every commit is signed. 63 files, 12,645 lines removed and 209 added.

- *Parts 1 to 3* (`3506876`, `c59504c`, `b93c867`): as designed. The production kernel built after them (at `a37c12c`, which changes no kernel source) has the same `.text`, byte for byte, as the one built from `98420c1` in the same lane (1,562,093 bytes; the coordinator's comparison). Its `.rodata` differs in 668 words, each the line number of a panic location that moved up.
- *Part 4* (`a37c12c`) *is reverted* (`e1cf6b6`). Mike was asked on 2026-11-19 whether the plan commands go and had not answered when the lane was merged, so `run --plan`, `gdb --plan`, `test guest --plan`, `guest-result` and `tooling/guest-harness.toml` stay until he does. `test guest --plan` prints a plan that names the removed feature; nothing reads it.
- *What the removal left behind* (`f7938ab`), found by the worker and sent back as a follow-up; `.text` still identical (the worker's comparison):
  - `activation/primordial.rs` is compiled only for the kernel target, where `deepwyrm_production_product` is now always set. Its 14 items under `not(deepwyrm_production_product)` are deleted and 15 attributes dropped; so are `LIVE_ADDRESS_SPACE_CAPACITY = 3` in `activation.rs` and one re-export in `syscall/mod.rs`. `lib.rs` and `object/mod.rs` keep the cfg, where it separates host from target builds.
  - 51 comments and reason strings that described selector or guest-test builds as present.
  - `write_bounded_test_evidence_record`, test-only code whose only caller was its own test, with that test and what only they used.
  - `xtask test host tasks` named two test files that do not exist (`x86_64_activation_contract`, `x86_64_memory_guest_contract`), before this change too. The names are removed, a test checks that every listed file exists, and all five filters pass.
- *The one change to production code* (`a034896`). `NativeSyscallRuntimeEntry` carried an optional quantum-expiry publisher for a runtime that publishes itself, which only the guest runtimes did. In production it was `None`, and the branch that used it could only halt. The field and the branch are gone: `enter` compares its pointer with the published binding, and an unbound slot halts as before, at another line. `enter` is 20 bytes smaller; the kernel's `.text` is 5,424 bytes larger, because 17 other functions were inlined differently (the power-off path now holds the two report functions). `kernel-check`'s stack bound passes, with the same figures by the worker's report.
- *Tests.* 1,629 host tests against 1,647: 18 fewer, each a test of deleted code, listed by name in the worker's reports. xtask's library has 46 tests with the plan commands kept.
- *Checked* by the coordinator at `a034896` with Wyrmroot `8aaf00e`: fmt, clippy (236 / 86), kernel-check, 1,629 host tests, `xtask check`, `xtask test host` (1,709 tests in 33 binaries) and its `tasks` filter; `dev-boot --check --sdk` plain, `--kvm`, `--kvm --smp` and `--smp --icount`. With the revert: fmt, clippy and xtask's 51 tests. The kernel's sources at `5288dba` are those of `a034896`. Lane `m8-guest-test-removal` is merged and retired.

**More dead code, not removed here.** The worker's reports and the survey name code that the retired selectors left and that this change did not touch:
- the DW1-C fixture in the scheduler, part of it outside `cfg(test)` (`Dw1cContinuationDetachRequest`, `Dw1cFinalSchedulerSnapshot`, `dw1c_final_snapshot`, `attempt_migration_revalidation_on`);
- `activation/primordial_diagnostic.rs`, a test-only module whose function only its own two tests call;
- the test-only q35 terminal-freeze fixture;
- four re-exports in `syscall/mod.rs` with no caller in the kernel-target build, under an `allow(unused_imports)`;
- the `deepwyrm_integrated` cfg, which the build script always sets (about 150 uses), and `deepwyrm_production_product` and `deepwyrm_dw1e_platform`, which are now set under the same condition.

These are **one cleanup step after M8's exit and before M8b's design is built**, unless Mike places it elsewhere (he was told on 2026-11-19). Each gets the same rule as here: deleted when no build uses it, with the production kernel's `.text` compared before and after.

### 13.21 M8 as built: the final boots and the stage's state (2026-11-19; closed by Mike the same day)

**The stage.** M8's steps are built at the development tier, each with its record: step 0, the two KVM findings and the halt records (§13.10); step 1, the measurement (§13.11); step 2, usage that is kept and a refusal only when nothing is owed (§13.12, §13.15); step 3, a first touch without what it does not need, served under the paging lock alone inside a window admitted ahead, in one walk of its backing's index (§13.13, §13.15 to §13.18); step 4, the reservation-slot wait (§13.19); and the four decisions Mike made at its exit (§13.20), with the guest-test stack removed.

One job's first touch under KVM is about 1.1 µs a page on one CPU and on four, where it was 15.2 and 13.8 at step 1. Three jobs at once touch a page each every 4.1 to 4.2 µs and are bound by the paging lock, whose scope is stage M8b.

**The final triple.** Deepwyrm `5288dba` (code; the checkout is at this record's commit after it), Wyrmroot `8aaf00e`, SDK `56eb579`. Wyrmroot keeps its pin of Deepwyrm `23972de`: `git diff 23972de 5288dba -- abi crates` is empty.

**Final boots (development tier, by the coordinator, 2026-11-19).** `dev-boot --check --sdk`, one at a time: once on one CPU, 4 times with `--kvm`, 4 times with `--kvm --smp` and once with `--smp --icount`. The first of each KVM mode and the two others ran at `a034896`, whose kernel sources are `5288dba`'s; the other six ran at `5288dba` (`.tmp/dev-boot/1795089537800896537` to `…1795090688151714910`). All 10 passed, each with `records-dropped=0`, `usage-check groups=48 mismatches=0` and `timer-arm deferred=0`, and no kernel panic in any serial log.

| Under KVM, real time | 4 boots, one CPU | 4 boots, four CPUs |
|---|---|---|
| One job's first touch, median ns a page | 1,115 to 1,127 | 1,089 to 1,122 |
| The fast serve in the kernel, mean ns | 868 to 876 (check 179 to 180, commit 313 to 323, tables 90 to 91, return 281 to 288) | 858 to 873 |
| The serve under T, mean ns (about 1 fault in 60) | 2,540 to 2,551 | 2,167 to 2,517 |
| Three jobs at once, each, median ns a page | | 4,098 to 4,202 |
| The fast serve with three jobs, mean ns | | 3,029 to 3,247, of which 2,225 to 2,435 is the check, where P is taken |
| Longest step | 1.04 to 1.09 ms (commit) | 0.97 to 1.05 ms (commit, fill or map) |
| Teardown owed, longest stretch | 87 to 93 ms | 212 to 327 ms |
| Finalization owed, longest stretch | 94 to 101 ms | 123 to 393 ms |
| Longest finalize gap | 5.0 ms | 4.3 to 5.0 ms |

Without KVM the times are QEMU's and are not hardware times: the one-CPU boot's longest step was 25.5 ms (commit).

**What M8 leaves, each with its place.**
- Three jobs at once wait for P: stage M8b (§2, §13.18).
- The plan commands (`run`, `gdb`, `test guest`, `guest-result`): kept until Mike answers (§13.20).
- The dead code the retired selectors left: the cleanup step of §13.20, after this exit and before M8b's design is built.
- A group at its limit waits out any dead job's owed teardown before it is refused: accepted by Mike (§13.20).
- The shell answering `foreign` after a deferred launch fails (§13.19 item 2d): closed with item 2 on the coordinator's reading of Mike's sentence; he can move it to Wyrmroot's own plan.
- Reported usage leaves the fault windows' credit out (§13.17): Mike was told on 2026-11-18 and did not object.

**Tooling.** M8 added nothing that closes with it. Its measurements are lines of the kernel's step report that `dev-boot --check` reads (`faults`, `faults-fast`, `fault-passes`, `fault-windows`, `fault-declines`, `t-lock`, `p-lock`, `usage-check`), and `--kvm` is a standing mode of `dev-boot`. The coordinator's boot and timing scripts are in `.tmp/coord` and in no tree.

**Lanes.** None: `worktree-lanes.py audit` names only the unregistered directory `.worktrees/deepwyrm/.tmp`, which predates M7. Nothing of M8 since `50473f1` is pushed at the time of this record.

**Closed by Mike, 2026-11-19**, on being shown this record and asked whether to close M8: "If it's done, it's done". He did not answer about the plan commands or the push, so both stand as above. Later the same day he answered on the plan commands: "Xtask commands go". The lane's revert was reverted on main (`438d9f3`), which deletes `run --plan`, `gdb --plan`, `test guest --plan`, `guest-result`, `harness.rs`, `harness/` and `tooling/guest-harness.toml`; xtask's library then has 33 tests.

## 14. The cleanup step after M8: what the survey found, and its scope (2026-11-19; decided by Mike the same day: C)

§13.20 scheduled one cleanup step after M8's exit for the code the retired selectors left. Sizing it showed that the five things named there are a small part of what the production kernel does not use. Nothing here is built; the scope is Mike's.

**Measured** (Deepwyrm `5288dba`, by the coordinator). The production kernel was built with `dead_code` and `unused_imports` forced on (`tools/pinned-cargo target rustc … -- --force-warn dead_code --force-warn unused_imports`; no source is edited, and module-wide `allow(dead_code)` attributes do not hide a forced lint). It reports 280 places in 68 files: 26 unused imports and 254 items that production compiles and never uses. `lib.rs` says as much where it allows them: "about 80 adapters and wait/termination entry points are reached only from host tests" and "about 50 scheduler and execution model entry points", both marked unpicked. Log: `.tmp/coord/cl-deadcode.log`.

Where they are, by count: `syscall/adapters.rs` 36, `task/scheduler.rs` 18, `task/termination.rs` 13, `debug/liveness.rs` 13, `device/interrupt.rs` 10, `arch/x86_64/smp.rs` 10, `arch/x86_64/context.rs` 10, and 61 other files with nine or fewer.

What they are, from the six largest:
- *Whole older entry points.* In `syscall/adapters.rs` the synchronous forms of calls that production now makes in steps or through the deferred paths: `wait_one_syscall`, `wait_many_syscall`, `thread_start`, `thread_exit`, `process_terminate`, `task_group_terminate`, `channel_send`, `object_get_info_v1` and its variants, `abi_get_info`, `clock_get`, and more. The file has 9,494 lines.
- *Whole unused mechanisms.* All of `task/termination.rs` (428 lines: the termination arena, its cursor, token and static) and the interrupt platform model in `device/interrupt.rs`.
- *Accessors and variants* on types production does use (the scheduler's `BlockToken`, trace capacity, three preemption-depth errors, `Yield`).
- *Not dead:* `debug/liveness.rs`'s read side is read by host GDB from memory and has no caller by design.

Beside these, three kinds of code no build or only a test build compiles:
- `deepwyrm_integrated`, a cfg the build script sets for every build, host included: a redundant term in 144 cfg attributes (*wrong: the compile-fail harnesses build with it unset; §14.1, as built*). It hides no dead arm (its 41 negated uses are all `not(all(deepwyrm_integrated, target_os = "none", …))`, which is true on the host).
- `primordial_completion_case` and `primordial_receive_failure_tag` in `primordial.rs`, under `cfg(test)` in a file compiled only for the target, so in no build; and `activation/primordial_diagnostic.rs`, a test-only module whose function only they and its own two tests call.
- Test-only fixtures of retired selectors: the scheduler's DW1-C fixture (about 150 mentions in the scheduler and its tests) and the q35 terminal-freeze fixture.

**What is not known.** How many lines the 254 items are, and which host tests reach production logic only through one of them. An older entry point that is deleted takes its tests with it; where those tests are the only ones of logic that production still runs through another entry, they must be pointed at the entry production uses, not deleted. That reading is most of the work.

**Three scopes.**
- *A, narrow.* The second list only: the redundant `deepwyrm_integrated` term, the code no build compiles, and the retired selectors' fixtures with their own tests. Rule as in §13.20: deleted when no build or no production path uses it, production `.text` compared before and after. One lane, one worker brief; a few hundred lines plus the fixtures.
- *B, full.* A, and every one of the 254 items triaged: deleted with tests that test only it, or put under `cfg(test)` when a test uses it to drive production code, or kept with a reason beside it (the GDB read side). Then the module-wide `allow(dead_code)` attributes come off, so that the production warning gate fails on new dead code. Its own stage: a design that lists each item with its disposition and each test that moves, built in several lanes by subsystem.
- *C, A now and B as its own stage,* placed by Mike (after M8b, or after M9).

**Recommendation: C.** A is cheap and finishes what §13.20 began. B is worth doing, because the allows are why a retired selector's code could stay compiled into production unnoticed, but it is a reading job of its own and none of it makes the kernel faster or changes what it does; M8b and M9 do.

**Decided by Mike, 2026-11-19:** "Do C". Scope A is built now (§14.1). Scope B is its own stage; he has not placed it, so §2 lists it after M9 until he does.

### 14.1 Scope A: design (2026-11-19; parts 1 and 2 built and merged the same day; part 3 dropped)

Read at Deepwyrm `539ca39`. One lane, built by an Opus worker, reviewed, checked and booted by the coordinator. The rule is §13.20's: code goes when no build compiles it or only its own tests use it, and the production kernel's `.text` is compared with the one built before, a difference being explained or the change wrong.

*One thing moves from A to B.* The q35 terminal-freeze code is not a test fixture that can be lifted out. Only its entry (`freeze_dw1e_terminal`) and three tests are test-only; its state (`terminal_freeze`, `terminal_snapshot`, `terminal_request`), the checks of it in `snapshot_delivery`, `record_pending_delivery` and the source reservation, and `request_terminal_retry` with its remote wake are compiled into the production interrupt path, where the state is never set. Taking it out is a change to that path and belongs with B's triage of `device/`.

*1. Code no build compiles.* `primordial_completion_case` and `primordial_receive_failure_tag` in `activation/primordial.rs`, and every other `cfg(test)` item in a file compiled only for the kernel target (xtask's `TARGET_ONLY_FILES`; `time/live.rs` has one). Then `activation/primordial_diagnostic.rs`, a test-only module that nothing outside it will use, with its two tests.

*2. The scheduler's DW1-C fixture.* It is `cfg(test)` throughout: the types `Dw1cSchedulerActorIdentity`, `Dw1cContinuationDetachRequest`, `Dw1cTerminalGate`, `Dw1cSchedulerActor`, `Dw1cSchedulerFixture` and `Dw1cFinalSchedulerSnapshot`; the scheduler state's `dw1c_fixture` and `dw1c_continuation_detach`; `IdleScheduleDecision::Detach`; the functions that install, stage, gate, acknowledge and snapshot it, with their wrappers in `task/execution.rs` and re-exports in `task/mod.rs`; and its hooks inside live scheduler functions, each a `cfg(test)` statement beside a `cfg(not(test))` twin. All of it goes, and each twin becomes the only code. A twin that only binds a constant so that shared code compiles (`let held_dw1c_expiry: Option<SchedulerQuantumTicket> = None;`) goes with the uses of that constant.
- *Its tests.* Ten tests in `task/scheduler/tests.rs` are named for the fixture (`dw1c_fixture_*`, `dw1c_final_snapshot_*`). A test is deleted only if everything it asserts is the fixture's own behaviour. A test that installs the fixture and also asserts something the production scheduler does is not deleted by the worker: it is reported with what it asserts, and the coordinator decides whether another test covers that or the test is rewritten without the fixture. The tests named `dw1b_*`, `dw1c2_*`, `dw1c3_*` and `dw1c4_*` are named for the phase that added them and test the live scheduler; they stay unless they install the fixture, and then the same rule applies.
- The test-only fault switches `accounting_underflow_fault` and `time_regression_fault` go only if nothing but the fixture's tests used them.

*3. `deepwyrm_integrated`.* The build script stops emitting and declaring it, and the term leaves all 144 attributes: `all(deepwyrm_integrated, a, b)` becomes `all(a, b)`, a lone `#[cfg(deepwyrm_integrated)]` is removed, and `not(all(deepwyrm_integrated, a, b))` becomes `not(all(a, b))`. No arm changes truth in any build. `kernel/tests/f11_ipc_ui.rs` names it and follows.

*Not in A.* `deepwyrm_production_product` and `deepwyrm_dw1e_platform` are set under the same condition and keep their two names. The `DW1C_*` pin-floor constants and their test in `activation.rs` assert a production capacity and stay. Tests named for a phase stay.

*How it is checked.* The four routine checks after each commit, `xtask check` and `xtask test host` at the end; `.text` compared after each of the three parts, expected identical for all three; every deleted test listed by name with what it asserted; the lint ratchet's rows lowered where counts fall. Then `dev-boot --check --sdk` plain, `--kvm` and `--kvm --smp` with Wyrmroot `8aaf00e`.

**As built** (Deepwyrm `872da10`, 2026-11-19: `005e7e4`, `5e9426e`). Built by an Opus worker from the coordinator's brief; reviewed, checked and booted by the coordinator. Every commit is signed.

- *Part 1* (`005e7e4`, 169 lines): as designed. Also `DeadlineRegistrationFailure::error` in `time/live.rs`. `.text` byte-identical to `77c70ed`'s (the worker's comparison).
- *Part 2* (`5e9426e`, 1,649 lines removed, 44 added): as designed, with the fields the design did not name (`terminal_retired`, `next_final_snapshot_token`, `next_final_snapshot_generation`) and `wake_with_migration_rejection_on`, a test-only helper only a fixture test called. Both fault switches went: only the snapshot read them.
  - *The tests.* The worker stopped, as told, on two of the ten fixture tests that also assert live behaviour no other test covered. One new test without the fixture now asserts both: `a_woken_thread_runs_under_its_blocked_generation_and_blocks_again_under_a_new_token`. It failed when each production line was deliberately broken (a reused block token; a new generation minted on the dispatch) and the lines were restored. For the other eight, each live assertion is named with the existing test that makes it, in the worker's report.
  - *Production code.* `.text` is 1,168 bytes smaller (1,566,349), all of it in `SchedulerState::assert_invariants`: the production side of one hook bound an always-`None` third ticket and the function built and walked a three-element array for it, which the compiler had not folded away. The worker put that one line back as an experiment and `.text` returned to the baseline's. The coordinator's build has the same `.text` as the worker's.
  - The lint ratchet's `wildcard_enum_match_arm` row fell from 86 to 77 and was lowered.
- *Part 3 is not built, and its premise was wrong.* `deepwyrm_integrated` is set by the build script for every Cargo build, but the compile-fail harnesses under `kernel/tests/` run `rustc` directly on kernel sources included by path, and only some cases of `f11_ipc_ui.rs` pass the cfg. With it unset those builds compile a subset of the kernel (`object/mod.rs` without its finalizer, `kernel_stack.rs` without the stack-layout constants). The worker applied the rewrite, four of the five harnesses failed, and it reverted and stopped. The cfg stays; §14's "a redundant term" is wrong and Mike was told.
- *Checked* by the coordinator at `5e9426e` with Wyrmroot `8aaf00e`: fmt, clippy (236 / 77), kernel-check, 1,618 host tests, `xtask check`, `xtask test host` (1,716 tests in 33 binaries); `dev-boot --check --sdk` plain, `--kvm` and `--kvm --smp` (`.tmp/dev-boot/1795096075069528297`, `…6207840353570`, `…6278012261167`), each with `records-dropped=0`, `mismatches=0` and no panic. Under KVM the fast serve is 861 to 871 ns and one job's touch 1,108 to 1,126 ns a page. Lane `cleanup-a` is merged and retired.

**For Cleanup B, noticed on the way.**
- The q35 terminal-freeze state and retry path (above).
- `SchedulerState::entry_migratable` checks `entry.migration_exclusion` only in test builds and is `true` in production, so the scheduler the host tests drive is not quite the one that ships. Not looked into.
- The compile-fail harnesses depend on `deepwyrm_integrated` being unset to carve a subset of the kernel; B's design reads them before it touches that cfg.

## 15. M8b: the paging lock's scope: design (2026-11-19; for Mike's decision)

§2: first touches in different address spaces do not serialise on P. §13.18's option C was the starting outline. This section is the coordinator's reading at Deepwyrm `872da10` and the design that follows from it. It keeps C's lock and drops C's writes: fast serves share P, and under a shared hold a serve writes nothing that P guards. Nothing is built.

Sources used: the plan (§13.16 to §13.18), `Plans/ARCHITECTURE_INDEX.md`, the code named below, and a read-only survey of P's holders by an Opus subagent whose findings used here were checked against the code. Prior art, supplemental: Linux's `mmap_lock` taken shared for a fault with the page-table lock beneath it, and its fault-around and transparent huge pages, which map or commit pages near a touch.

### 15.1 What the reading found

- *P today.* One test-and-set bit and a value, `ActiveDeepPaging`, handed out as `&mut` (`runtime_authority.rs`). It is taken at 50 places beneath T, 25 for a usercopy with no T, and in one place for the fast serve (`serve_user_page_fault_fast`). Holds that grow with a size are map, unmap, protect and the teardown loops; everything else is bounded.
- *What P's value is.* The role manager, with the buddy allocator and the role table inside it; the root bindings; the live journal's storage; the pin tracker; the fault windows, one slot a CPU. The role manager, the journal and the pin tracker are each one structure for the whole kernel.
- *What a fast serve reads.* Its window; the root bindings and the address space's residency (that space's own lock); the scheduler and the timer expiries (their own locks); three table entries and the role records of three tables; its backing's index; and for the return, two more walks of four entries each. Page-table entries are reached through the direct map with atomic loads and stores.
- *What a fast serve writes that P guards.* When it commits a page: a slot off the role table's one free list, a run from the one allocator, the start index, the manager's version, the role record, the frame's zeroes and one index entry (`commit_on_demand_page_within`, `take_run`, `occupy`). Then its window's credit.
- *What it writes that P does not guard:* the leaf (one atomic store), the pin tracker's mutation slot (its own lock), and the frame's flags.
- *Three things in the way of sharing.*
  1. Every role-table read goes through a slice of the whole table (`self.roles.as_slice()`, sixteen sites in `frame_roles/slot.rs`), and a role slot is a 48-byte record holding a Rust enum. A serve that wrote a slot while another read the table would need the slots rebuilt from atomics, or raw-pointer access with an ownership argument, on the fast path's every read.
  2. The pin tracker has one mutation slot for the whole kernel. A second leaf write at the same moment is refused (`UserPinError::Conflict`), after its commit.
  3. The fast serve's session and publisher are built from `&mut` borrows of the role manager, the root bindings, the journal and the whole window table. None of those types can be shared as they are.
- *A page already committed needs none of the guarded writes.* A touch of a committed page with no leaf is served today as a commit of zero frames: the walk, one index resolve, the leaf, the return. All of it is reads, the leaf's atomic store and the pin tracker.

### 15.2 The design

**P becomes a reader-writer lock, and a shared hold only reads what P guards.** A fast serve that needs a frame takes P exclusively, as today. A fast serve of a page that is already committed takes P shared. The kernel then commits pages ahead of a sequential stream of touches, so that most of a stream's touches are of committed pages.

*Rejected: sharing the commit itself* (§13.18's option C as outlined: frames taken ahead for each CPU, a serve writing its role record and index entry under a shared hold). It serves touches anywhere in a mapping in parallel, which this design does not. It costs new `unsafe` in the role table for every fast-path read and for the record write, a new frame role and its lifecycle, a lock for each address space, and a rule or a lock for a backing mapped twice. This design gets a stream's touches in parallel with none of those. If random touches from several jobs at once turn out to matter, that design is still open; this one does not close it.

**Step 1: the lock, and the shared serve of a committed page.**

- *The lock.* `PagingLock` holds one atomic word: a writer bit, a writer-waiting bit and a reader count. `lock()` is exclusive and is every existing call, unchanged in meaning. `lock_shared()` is new and is reachable only from the guard-free fault access. A shared acquirer waits while a writer holds or waits, so a writer is not starved; an exclusive acquirer sets waiting, waits for the count to reach zero and takes. Both call the spin service as today. The shared guard derefs to `&P`, never `&mut P`.
- *The Stop barrier* (`stop_barrier`: lock and unlock P after publishing a Stop) keeps its meaning: an exclusive acquire waits out every shared holder, and a shared serve that starts after it sees the Stop.
- *The shared session.* `ActiveDeepPaging::try_build_shared_fault_session(&self, root, process)` makes the checks `try_build_live_session` makes, in its order, and returns a `SharedFaultSession` holding `&FrameRoleManager`, `&AddressSpaceRootBindings`, `&UserPinTracker`, `&LiveFaultWindows` and its own scratch target for this CPU. It has no journal. It implements `UserReturnMappingValidation` with the walk `LiveProcessAddressSpace` uses, moved to a function over `&FrameRoleManager` and a target that both sessions call.
- *The leaf.* `find_touched_leaf` and `write_touched_leaf` need only `&FrameRoleManager` and a target. They move to a `TouchedLeafWriter` that the publisher builds from its own borrows and the shared session builds from its; one implementation, both callers. The shared session's writer has no commit: a page with no frame is "not committed".
- *The serve.* `serve_fast` keeps its nine steps. Its paging trait gains nothing; a second implementation, `LiveSharedServe`, has a leaf whose `commit_within` returns `Done(0)` for a committed page and a new `FastCommit::NotCommitted` otherwise, which `serve_fast` returns as a new decline, `NotCommitted`, before anything is written. `spend` is never called, since no frame is taken.
- *Which serve a fault tries.* Each CPU's carrier keeps one owner-local flag, "the last fast serve here took no frame". Set, the gate tries the shared serve first and, on `NotCommitted`, clears the flag and runs the exclusive fast serve in the same fault. Clear, it runs the exclusive serve, which sets the flag when it took no frame. Every other decline of the shared serve goes to the serve under T, as the exclusive serve's declines do.
- *The pin tracker.* One mutation slot for each CPU in place of one. `begin_mutation` refuses, as today, a teardown of the address space and an overlapping pin, and refuses another CPU's mutation only when it is in the same address space and overlaps. A pin is refused by any overlapping mutation, as today by the one.
- *What a shared holder may write,* and why each is safe beside another shared holder: a leaf, by one atomic store, where two serves of one page store the same entry; its CPU's pin-tracker slot, under the tracker's lock; its CPU's scratch leaf, when a table is outside the direct map; the step report's atomics; its own frame. It writes no window, no role record, no index entry and no table but the leaf.
- *`unsafe`.* In the lock only: the shared guard's `&P` beside other shared guards, with the argument that every path from `SharedFaultSession` reads or uses a structure's own lock or an atomic. No new `unsafe` in the role manager, the index or the publisher. The review reads every function reachable from `SharedFaultSession` for a write.
- *Report lines.* `faults-shared served= total-us= longest-us=` and its parts; `fault-declines` gains `not-committed=`; `p-lock` gains `source=fault-shared`, with waits counted as for the others.
- *Host tests.* The lock: shared holders overlap, an exclusive holder excludes both kinds, a waiting writer stops new readers, with real threads. `serve_fast` over a shared model: every decline writes nothing; `NotCommitted` precedes any write. The leaf writer: the shared and the exclusive paths write the same entry bit for bit for a committed page. The pin tracker: two mutations in two address spaces, two in one that overlap, a pin against each.
- *The measurement that decides step 2.* `touch-loop` gains a mode that commits its object with `memory_object_commit` before touching it (Wyrmroot, `hello`). Under KVM, one job on one CPU, one on four, and three at once, against the same build's ordinary `touch-loop`. The three-at-once figure is the whole prize: it is what a stream could reach if every touch were of a committed page. If three jobs at once are not each well under today's 4.1 µs a page, steps 2 and 3 are not built.

**Step 2: commit ahead of a sequential stream** (outlined; designed in full after step 1's numbers).
- A window's 64 frames of credit are admitted when it opens (§13.16). For a stream, the serve under T that opens the window commits those frames at once, as the pages after the touched one, with the commit step's batch code, and the window holds their range in place of credit. The group is charged what it is charged today; reported usage leaves the untouched ones out, as it leaves credit out.
- A stream is detected from the fast serves a window has already made: each records its page, and a window whose touches were mostly each the page after the last opens the next one ahead. A window opened ahead that is closed mostly untouched turns it off.
- The touches then find their pages committed and are served shared; the first past the range is `NotCommitted` and opens the next window.
- A touch that is not part of a stream is served as today, from position-independent credit, exclusively.

**Step 3: giving back what was committed ahead and not touched.** When a window closes, each page of its range whose leaf is empty is decommitted, if the object has exactly one mapping; the close is under T and P, so both are readable. The group's charge then falls as it does today when credit is dropped. Before a quota or `NO_MEMORY` refusal windows are closed first, as now, and that returns the frames.

### 15.3 What it should be worth, and what it will not do

Estimates from §13.21's parts, not measurements: a shared serve is the check, a walk, the leaf and the return, about 750 ns in the kernel, in parallel. The exclusive work left for a stream is one serve under T and one batch commit for each 64 pages; a commit step takes and zeroes 512 frames in 11.5 µs (§13.11), so about 70 ns a page together. Three jobs streaming would each see about 1.1 µs a page where they see 4.1. One job may gain a little, because a batch commit is cheaper per frame than 64 single ones.

It does not help touches scattered over a mapping from several jobs at once: those stay exclusive, at today's speed. It does not shorten the calls under T, which hold P exclusively for two fifths of its held time in a three-job boot (§13.18), and a shared serve waits for them.

### 15.4 Decisions this asks of Mike

1. This design (shared holds that only read, and committing ahead of a stream), or the full sharing of §13.18's outline, or neither.
2. If this design: build step 1 with its measurement and bring steps 2 and 3 back with the numbers.
3. Step 2 makes the kernel commit up to 64 pages a program has not touched yet, for as long as its window is open; step 3 returns the untouched ones when it closes. The alternative is to leave them committed, which is simpler and is what transparent huge pages do, and charges a group for them. The design above returns them.

### 15.5 Step 1 as built and measured (2026-11-19)

Mike, 2026-11-19, on §15.4: "go for step 1". Built by an Opus worker in two lanes from the coordinator's briefs, reviewed by the coordinator (the security review included), merged as Deepwyrm `9b6235a` (ten commits, `3a0acfb` to `c8cb09c`) and Wyrmroot `6b7d9a0` (`3c1382e`, `d2fab35`). Both lanes are retired.

**What differs from §15.2.**
- *A second `unsafe`.* §15.2 said the lock only. Building a `TouchedLeafWriter` outside the journal pairs a target with a root and an address space, which this code already treats as an unsafe boundary (`X86AddressSpacePublisher::new`). The writer's constructor is `unsafe fn` with its own contract, not the publisher's: other writers over the same root may exist on other CPUs; each stores only an empty leaf inside a span its CPU holds in the pin tracker. `SharedFaultSession::leaf_writer` has the one call. The alternative, a safe constructor, would have weakened the boundary.
- *A leaf is stored only while it still reads empty.* §15.2 said two serves of one page "store the same entry". That is not harmless: the second store clears the dirty bit while the first CPU's TLB holds the entry as dirty, so the bit is lost for good. Nothing reads it today; it was fixed, not accepted. The store reads the entry inside the span and stores only when it reads 0 (`AtomicPageTableTarget::apply_if_empty`, a safe method with a default, part of the trait's contract; the live target makes it the store's own preflight read). Two serves of one page cannot hold overlapping spans at once, so the later one reads what the earlier stored. When their spans do overlap, the second is refused, counted in `fault-declines leaf=`, and served under T.
- *Report lines.* `fault-passes` did not get `shared=`: the record would not fit. `fast=` counts shared serves too; their count is `faults-shared served=`. `faults-shared` has no `commit-us`; its `tables-us` runs from the end of the checks to the leaf's store. `not-committed=` is its own record, `fault-declines-shared`.
- *The flag* is cleared when this CPU's serve under T runs, the only place a window is opened or replaced.
- *The session* holds no root-bindings table: nothing after the checks needs it.

**Checks at the merged tips,** run by the coordinator: fmt, clippy 236 / 77, `kernel-check`, 1,641 host tests (1,618 before), boots plain and `--kvm`, and three `--kvm --smp` boots of the pair. Wyrmroot's fmt, clippy and 1,300 unit tests are the worker's report; its check passed in every pair boot.

**Measured,** KVM, four CPUs, three boots of the merged pair, with three boots of `438d9f3` in the same session as the base. `touch-loop 64 20`, median ns a page; the kernel's own stamps, ns a fault.

| | base `438d9f3` | step 1 |
|---|---|---|
| One job | 1,083 to 1,124 | 1,115 to 1,136 |
| One job, object committed first | | 1,004 to 1,030 |
| Three at once | 4,125 to 4,538 | 4,583 to 4,701 |
| Three at once, committed first | | 2,804 to 2,830 |
| Exclusive fast serve, one job | 854 to 874 | 880 to 883 |
| Shared serve, one job | | 730 to 759 |
| Shared serve, three at once | | 1,920 to 2,044, of which 1,252 to 1,369 in the check part |

- *The shared serve works.* 327,576 of the committed run's 327,680 pages were served shared, and none was declined as not committed.
- *Three committed jobs are at 2.8 µs a page, not §15.3's 1.1.* About 1.2 µs of each shared fault is wait for P. In the first such boot 6% of shared holds waited, about 19 µs each. The coordinator's reading, not confirmed by a measurement of who held: they wait on the other jobs' exclusive holds for whole-object commits and unmaps, which this test makes every round. Step 2's commits ahead would be exclusive holds of the same kind, so the estimate for three streams with step 2 is now 1.5 to 2 µs a page, against 4.1 to 4.5 today. An estimate.
- *The ordinary path pays about 15 to 20 ns a fault* (2%). As first built it paid 65. Mike, 2026-11-19: "Fix it first I guess", then "Give it one more dig". Found by booting each commit and then seven single-change trial builds: the leaf writer's and the pin tracker's bodies had stopped inlining where they used to (about 15 ns, fixed by attributes); the re-read was a second full read of an entry the store already read and discarded (about 30 ns, fixed by `apply_if_empty`); the scheduler check had become a shared out-of-line function (about 10 ns, fixed by inlining it). What remains is the per-CPU mutation slots, about 10 ns in a trial with one slot. The gate costs nothing measurable.
- *Three ordinary jobs at once:* no regression shown. The kernel's fast-serve figure in that run is 3,165 to 3,290 ns against the base's 3,158 to 3,210, and the job figure's ranges nearly meet.

**Left, and where it goes.**
- `fault-passes` and `faults-fast` can pass a record's 192 bytes when their counters reach about twelve digits each; `faults-fast` was so before M8b. Neither is in the record-length test. Scheduled: M8b's exit shortens or splits them and adds them to the test.
- Who holds P while shared serves wait is not measured. Scheduled: step 2's design, which needs it, if Mike takes step 2.
- The publisher's find and write are global symbols called through an address table since they were marked `inline(never)`; at `438d9f3` they were local and called directly. A trial that made them local inlined the find and cost 45 ns. Left as it is; recheck at M8b's exit with the other timings.

**For Mike:** steps 2 and 3 (§15.4 item 2), with the numbers above.

### 15.6 Step 2: commit ahead of a stream: design (2026-11-19; for Mike's decision)

Mike, 2026-11-19, on §15.5: "Design it". Nothing is built. Read for this: `memory/address_region/fault_window.rs`, the serve under T (`serve_user_page_fault` in `primordial.rs`), `commit_on_demand_step`, and the step-report lines of the merged pair's boots.

**Who holds P while shared serves wait** (§15.5's scheduled item; from the `p-lock` lines of two `--kvm --smp` boots of the merged pair, second boot). Shared holds: 1.54 and 1.60 million, 9% waited, 11.5 to 11.8 µs each wait, 1.7 s in all. Exclusive fast serves barely run during the committed jobs, so the holders are the calls under T: 467,000 to 476,000 holds, 2.26 s held, 4.7 to 4.8 µs each. Of that, the commit steps are 3,040 steps of 91 µs (0.28 s); the rest is mostly unmap, which every round of every job makes over its whole 64 MiB. So the committed run's 2.8 µs a page is the shared serve plus waits for the test's own unmaps and whole-object commits. Step 2 removes neither the unmaps nor the commits; it moves the commits into small holds.

**The design: a stream's window spends its credit at once.**
- *No new accounting.* A window's credit is already an admitted charge on the object's weight, and a fast serve turns one frame of it into a committed page (`commit`, then `FaultWindows::spend`). Committing ahead is the same conversion for many frames in one hold: the serve under T, after it opens or tops up the window, commits the pages after the touched one, at most the window's credit, and spends what the commit took. The weight does not change; the invariant (weight = committed frames + credit) holds as it does today. A window left with no credit is a state that exists today, after its 64th fast serve.
- *How much.* The window's credit: at most 64 frames (`FAULT_WINDOW_FRAMES`), fewer near the mapping's end. No larger and no ramp: a 64-page batch is one exclusive hold of about 11 µs at the measured 178 ns a frame, the length of the holds shared serves already wait for; a 512-page batch would be one of 91 µs.
- *When: only for a stream.* The window records, at each open or top-up under T, the address served (`base`) and the credit it then had (`granted`). The next serve under T for the same window is a stream when its address is exactly `base + (granted - credit now + 1)` pages: every frame spent since was a touch, and this touch is the next page. A new page table in the middle fits the rule (fewer spent, nearer address); a touch anywhere else does not. After a commit ahead the window records the end of what it committed (`ahead_end`), and a serve under T at exactly that address continues the stream; one inside the range (a missing page table) changes nothing; one anywhere else ends it, and the window is an ordinary credit window again. Forward streams only.
- *The touches after it* find their pages committed. The gate's flag is set by the serve under T when it committed ahead, so the next fault tries the shared serve first. The first touch past the range finds no frame; with no credit left the shared serve answers the existing `Credit` decline, not `NotCommitted` (its leaf's `commit_within` already receives the credit as its limit), and the fault goes straight to the serve under T, which commits the next 64.
- *The commit* is the commit step's take over a page range of the backing, with a frame limit, called with the session the serve under T already holds; pages already committed in the range cost nothing and are skipped. A refusal (`NO_MEMORY`, capacity) commits what it could, spends that, and leaves the rest as credit: the stream goes on from credit, as today.
- *What a shared holder may write* does not change. All of step 2 is under T and P exclusive.
- *Report:* `fault-ahead commits=<n> frames=<n> us=<n>` (holds that committed ahead, frames taken, time), and `streams started=<n> ended=<n>`.
- *Host tests* (behaviour): the stream rule over the window model (sequential touches start one; a table miss mid-window keeps it; a touch elsewhere ends it; the end of a mapping); the weight invariant after a commit ahead, a partial one and a refused one; the shared model's `Credit` answer past the range.
- *Wyrmroot:* nothing new to build. The ordinary `touch-loop` runs are the measurement, and the check gains the two lines and a floor on shared serves in the ordinary single run.

**Untouched pages committed ahead** (§15.4 item 3, which Mike has not decided). A stream that stops leaves at most 64 pages (256 KiB) for each CPU committed and never touched, until the range is unmapped or decommitted. They are frames of the object, charged to its group and counted in its reported usage; today the same 64 are charged as credit and not reported.
- *Recommended: leave them committed* (no step 3). It is the number the group is already charged, it needs no walk at close, and random touches never cause it.
- *Alternative: step 3,* give them back when the window closes: a walk of up to 64 leaves under T and P at every close of a stream's window, and a rule for objects mapped more than once.
- *Risk either way:* a Wyrmroot check that compares reported usage with pages touched may move by up to 64 pages a CPU for sequential touches; the worker finds each and the coordinator decides it.

**What it should be worth.** Estimates, labelled as such.
- *Three streams at once:* 1.5 to 2 µs a page against 4.1 to 4.5 today. The floor is not the 1.0 µs of one committed job: the other jobs' unmaps still hold P exclusively, as in the committed run's 2.8.
- *One stream:* about the same as today, between 7% faster and 7% slower. A shared serve is 730 ns against the exclusive one's 880, but the commit it no longer does is still done, in the batch, at somewhere between 51 and 178 ns a frame (the two boots' commit-step figures; which applies to a 64-frame batch is not known), plus one serve under T for each 64 pages as today.
- So step 2 is for concurrent streams only. If the first build's `fault-ahead` line shows a frame costing near 178 ns, one stream loses about 60 ns a page and Mike is asked again before the merge.

**Decisions this asks of Mike.**
1. Build step 2 as above (64 pages ahead, forward streams, no ramp), or stop M8b at step 1.
2. Untouched ahead pages: leave them committed and reported (recommended), or build step 3.

### 15.7 Step 2 as built and measured (2026-11-19)

Mike, 2026-11-19, on §15.6: "Build step 2"; on the numbers below: "Merge it". Deepwyrm merge `788661d` (lane commits `5b28081` the stream rule and `spend_ahead`, `e6489e9` the range commit within a frame limit, `a5b2020` the commit ahead in the serve under T, the gate's flag, the shared answer past the range and the report). Wyrmroot merge `177e45a` (lane commit `ded2cbe`: the check's page sum counts shared serves, and it reads the two new lines). Both merges are unsigned: the key was locked (Mike's standing word: commit unsigned, re-sign before a push). The implementation is an Opus worker's; the coordinator reviewed both diffs and ran every check and boot below.

**Checks, development tier, on the pair `a5b2020` + `ded2cbe`** (the merged trees are identical to the lanes). Deepwyrm: fmt, clippy (236 / 77, the ratchet unchanged), `kernel-check`, 1,658 host tests, none failing. Wyrmroot: fmt, clippy, 1,303 unit tests. `dev-boot --check`: three of three with `--kvm --smp`, one of one plain; `usage-check mismatches=0` in every boot. Five boots of the kernel lane with Wyrmroot `6b7d9a0` failed only at the old check's page sum, which did not count shared serves.

**Measured** (KVM, four CPUs, three boots each; median ns a page of `touch-loop 64 20`):

| Run | Before M8b (`438d9f3`) | Step 1 | Step 2 |
|---|---|---|---|
| One stream | 1,083–1,124 | 1,115–1,136 | 1,139–1,148 |
| One stream, committed first | n/a | 1,004–1,030 | 1,015–1,018 |
| Three streams at once | 4,125–4,538 | 4,583–4,701 | 2,939–2,981 |
| Three at once, committed first | n/a | 2,804–2,830 | 2,702–2,796 |

- *Commit ahead:* 128 to 166 ns a frame; in the first boot about 483,000 frames in 7,560 holds (64 a hold), streams started 516 to 519 and as many ended.
- *Shared serve:* 744 to 750 ns with one job; 1,845 to 2,072 with three at once, of which 1,172 to 1,389 is the check part, which holds the wait for P.
- *The serve under T* now includes the batch: its mean is 9.0 to 9.8 µs over about 9,300 faults in the first boot, where it was about 2.3.
- *Exclusive fast serve:* 951 to 976 ns over about 79,000 faults in the first boot. It now serves mostly the faults after a new page table, so the figure does not compare with step 1's 880 over 560,000.

**Against §15.6's estimates.** Three streams: 2.9 µs, not 1.5 to 2. Ordinary streams now run at the committed runs' rate, which is what the design can reach; the estimate put the other jobs' unmaps too low. One stream: 15 to 20 ns a page slower than step 1 (1 to 2%), inside the estimate's range; Mike was asked before the merge, as §15.6 said, and accepted it.

**Where the build differs from §15.6.**
- The brief said a window's target clips the batch to the mapping. It does not (a kept window's credit is never lowered), so the commit ahead clips to the mapping's end itself.
- A frame taken for an index node between two touches breaks the exact-address start rule now and then; the next window starts the stream instead.
- A range found partly committed ends the stream and the next window restarts it.
- `fault-declines credit=` rises by about one for each range: the touch past the range, as designed.
- `streams started=` counts at the first `spend_ahead`, not when the rule first holds.
- The check's floor is on `fault-ahead frames=` in the first boot (half the ordinary run's pages), not on shared serves in the ordinary run.

**Untouched pages committed ahead** stay committed and reported, as §15.6 recommended; Mike did not choose step 3. No Wyrmroot check moved because of them.

**Scheduled for M8b's exit**, with §15.5's items:
- one look at the single stream's 25 to 55 ns a page over the kernel before M8b (the batch's cost a frame and the serve under T that carries it), timed, not counted;
- the wait for P that three streams still pay (1.2 to 1.4 µs a shared fault): split the exclusive holds by caller in the report (unmap, commit ahead, the rest), so the next step, or closing M8b, is decided from a measurement.

### 15.8 Who holds P exclusively under T: the report's split (2026-11-19)

Mike, 2026-11-19, on §15.7's two choices (split the lock wait, or close M8b): "1". This is §15.7's second scheduled item, built now. It changes the report only; no lock, serve or path changes.

**What is missing.** `p-lock … source=runtime` is every exclusive hold of P beneath a T guard, in one figure for each CPU. Three streams' shared serves wait 1.2 to 1.4 µs each for those holds, and the report cannot say whether they are unmap's, the commit ahead's or something else's.

**The design.** Read for this: `step_report.rs` (`StepCall`, `DrainSource`, `step_ended`, `t_lock_released`, `p_lock_released`) and `runtime_authority.rs` (`PagingSource`, `time_release`).
- A step's call is known only when the step ends, so a `runtime` hold is kept per CPU as *pending* when P is released (count, how many spun, wait sum, held sum, longest hold), and filed when its owner is known:
  - at `step_ended(cpu, call)`, when a step was being timed, the CPU's pending holds go to that call's bucket (`map`, `unmap`, `protect`, `fill`, `commit`, `create`, `teardown`, `release`, `finalize`);
  - at `t_lock_released(cpu, source)`, when no step is being timed on the CPU (corrected after the first boots, see "As built"), whatever is pending was held outside any step and goes to the T hold's source (`gate`, `syscall`, `fault`, `idle`, `other`). The serve under T, with its commit ahead, is `fault`; `fault-ahead us=` already gives the batch's part of it.
- `fault`, `usercopy` and `fault-shared` holds are not touched: no fast serve gains an instruction.
- A step timed inside another (`timed`) files what the outer step held before it under the inner call. That is a small misfiling the report accepts.
- *Report:* after the `p-lock` lines, one line for each bucket with a hold, summed over CPUs: `p-held by=<name> count=<n> waited=<n> wait-us=<n> held-us=<n> held-longest-us=<n>`. The `p-lock` lines do not change, so the buckets' counts sum to the `runtime` counts, less holds still pending when the report is written.
- *Host tests* (behaviour, over `StepTally`): a hold inside a step files under its call; one outside files under T's source at T's release; the three other sources never file; two CPUs do not mix; the longest hold is kept; the buckets sum to the `runtime` figures; the longest possible line fits a record.
- *Wyrmroot:* its second-boot print list gains `p-held `; nothing is required of the line's counts.

**What it decides.** From the second boot's `p-held` lines with three streams at once: if unmap holds most of the exclusive time, the next step is unmap's hold length or scope; if the serve under T does, it is the batch; if neither stands out, M8b closes at step 2.

**As built and measured** (2026-11-19). Deepwyrm merge `a78085d` (lane commits `6b23cfd`, `e54e25b`), unsigned: the key was locked, and Mike said to commit unsigned ("2"). An Opus worker built it; the coordinator reviewed both diffs and ran the checks and boots. Checks on `e54e25b`: fmt, clippy (236 / 77), `kernel-check`, 1,668 host tests, none failing; `dev-boot --check` with Wyrmroot `177e45a`: three of three `--kvm --smp`, one of one plain.

- *The design's error.* The first build (`6b23cfd`) filed pending holds at every release of T. A step of a call in steps ends at the safe point after its T hold is released, so every map, unmap and protect hold landed under `syscall`. `e54e25b` leaves holds pending while a step is being timed.
- *Known misfiling.* A commit or create step does its work inside the safe point's own T hold, where no step is being timed, so its holds file under `syscall`. The `commit-steps` line gives the commit part (0.26 s of `syscall`'s 0.32 to 0.39 s below).

**Three streams at once** (the second boot's two runs, three boots; exclusive time P was held beneath T, by owner):

| Owner | Holds | Held | Share | Longest hold |
|---|---|---|---|---|
| unmap | 18,800–20,900 | 1.51–1.69 s | 64% | 467–574 µs |
| syscall, outside a step (commit steps 0.26 s) | 289,000–306,000 | 0.32–0.39 s | 14% | 199–1,275 µs |
| fault, the serve under T (commit ahead 0.24–0.25 s) | 75,000–91,000 | 0.28 s | 11% | 272–278 µs |
| map | 13,300–15,300 | 0.21–0.24 s | 9% | 373–400 µs |
| finalize | 9,800–11,500 | 0.03 s | 1% | 106–137 µs |
| all others | | under 0.01 s | | |

Shared serves waited 3.0 to 3.6 s in all for those holds, about 11 µs a wait. An unmap hold is about 81 µs for about 100 pages: 0.8 µs of exclusive hold for each page unmapped, which is each job's own unmap of its 64 MiB every round.

**What it decides.** Unmap is the holder; the commit ahead is 10% and is not the next step. Whether M8b goes on to unmap (what its 0.8 µs a page is, and whether all of it needs P exclusively) or closes at step 2 is Mike's.

**Scheduled for M8b's exit**, with §15.5's and §15.7's report items: file commit and create steps' holds under their own call; add `p-held ` to Wyrmroot's second-boot print list (the numbers above were read from the boots' serial logs).

### 15.9 M8b's exit (2026-11-19)

**Mike's decision.** Asked how much the remaining nanoseconds matter ("I feel we've gone down a rabbit hole"), the coordinator recommended closing M8b at step 2: M8 took a first touch from about 15 µs to about 1.1, step 2 took three streams from 4.6 to 2.9 µs a page, and what is left is a few percent or belongs to the benchmark's own whole-object unmaps. Mike: "The report fixes can stay". So:
- *Closed, not built:* a step for unmap's hold of P (§15.8); the look at one stream's 25 to 55 ns a page (§15.7); the recheck of the indirect calls on the publisher's find and write (§15.5). Lock contention is taken up again only when a real workload shows it.
- *Built:* the report fixes below.

**The report fixes.** Deepwyrm merge `f3d0c9a` (lane commit `24d4244`), Wyrmroot merge `7325375` (lane commit `1c47dfa`); unsigned, the key still locked. Opus workers built both; the coordinator reviewed both and ran the checks and boots.
- A call's safe-point T hold belongs to the call: holds of P inside it stay pending and are filed under the call after the safe point, so commit and create no longer file under `syscall` (§15.8's known misfiling). With three streams, `commit` now shows 0.27 to 0.29 s and `syscall` 0.04 to 0.07 s.
- `faults`, `faults-fast` and `fault-passes` are two records each (`faults-parts`, `faults-fast-parts`, `fault-passes-other`), so none can pass 192 bytes; the record-length test covers them at 17-digit values. `faults` was not in §15.5's list and had the same fault.
- Wyrmroot's check reads the split lines and prints `p-held` from the second boot.

**Checks, development tier, on `24d4244` + `1c47dfa`** (the merged trees are identical). Deepwyrm: fmt, clippy (236 / 77), `kernel-check`, 1,671 host tests, none failing. Wyrmroot: fmt, clippy, 1,305 unit tests. `dev-boot --check`: five of five `--kvm --smp`, two of two `--kvm`, one of one plain, and three more `--kvm --smp` on the merged pair; `usage-check mismatches=0` and `records-dropped=0` in every boot. Median ns a page over the five: one stream 1,135 to 1,171; committed first 1,012 to 1,019; three at once 2,953 to 3,001; three at once, committed first 2,128 to 2,751.

**Two things found at the exit.**
- *`t-lock` can pass a record by 1 to 4 bytes* when every value has 17 digits; in microseconds that is about three thousand years, and the line is tested at ten digits. Recommended to Mike: accept as it is. If he does not, its two `-longest-us` fields are renamed with the first report change of M9.
- *An occasional long hold in a syscall.* In 6 of the 8 `--kvm --smp` boots of the exit pair, and in 2 of 5 boots of the pair before it (`df06930` + `177e45a`, booted again in pinned lanes for this), one syscall held T for 8 to 22 ms in the second boot, with one hold of P of 7 to 12 ms inside it and outside any step; in the nine boots of the three builds before that, earlier the same day, the longest was 3.3 ms. So the exit change did not cause it. Whether it is a kernel hold or a vCPU the host descheduled is not known. Scheduled: one look at M9's entry (which syscall, and whether it shows without KVM's wall time), unless Mike drops it.

## 16. M9: overcommit and the out-of-memory path: design (2026-11-29)

Mike, 2026-11-29: "complete the memory stack. Do not stop until it's done." With that the coordinator settles the open questions below by its own recommendations and builds; each choice made in Mike's place is listed in §16.9 for him to overturn. Read at Deepwyrm `801ba93` and Wyrmroot `7ab7ee3`. Sources used: §11 (the direction), §8 (M6), §10 (M5's budget rule), §13.12 part b (the owed rule), two read-only surveys of the kernel's exhaustion paths and of system-init's job handling, and the code named below. Prior art: Linux's `oom_kill.c` and `mm_overcommit` documentation, as §11 maps them; not read again for this design.

### 16.1 What happens today

- *Who can run out of what.* system-init makes one "jobs" TaskGroup whose MEMORY_PAGES limit is free RAM less the resident reserve (max of 256 MiB and an eighth of free), and each job a child group limited to its budget, min(half the jobs limit, the platform cap). Every frame a job causes is charged: touched pages, index nodes, page tables. So jobs cannot take the machine's last frame; what several jobs can do, each inside its own budget, is fill the jobs group. In the check boot (2 GiB, budget 512 MiB, four shell jobs) four jobs are enough.
- *What the kernel does then.* A first touch whose charge a limited group refuses (`admit_fault_charges`, `NO_RESOURCES`), or that finds no frame (`NO_MEMORY`), ends the touching Process with `DW_TERMINATION_RESOURCE_POLICY` unless the refusal is owed (§13.12 part b). It does not matter whether the group that refused was the job's own or the pool above it, so the job that touches next dies, not the job that holds the memory (§9, "Global frame exhaustion kills whichever process touches next").
- *An on-demand create* is refused only above 2^36 pages; nothing compares it with RAM.
- *A page fault cannot block.* The gate returns to the program, retries its hold of T, or ends the Process. `Released` (an owed refusal that took an owed step) returns so the touch faults again.

### 16.2 Decisions

1. **Two kinds of refusal.** A refusal is the job's *own* when the nearest live limited group of either charge's tag refuses (tags list limited groups nearest first; a job's own group is that group). It ends the Process as today: the job spent its budget. A refusal is a *pool* refusal when only farther groups refuse, or when no frame is free (`NO_MEMORY`). A pool refusal is nobody's fault in particular, and it is the one M9 changes.
2. **A pool refusal waits, by faulting again.** The fault is not served and the Process is not ended: the thread gives up the CPU and returns to the program, where the touch faults again. This reuses the return a `Released` fault already takes. It is a poll, not a block: the exception path has no blocked operation and building one (a wait entry, a wake from every free and uncharge, Stop and terminal handling of a thread blocked in a fault) would be new machinery in the stop protocol for a state that lasts until userspace kills a job. The cost is that a waiting thread uses CPU when nothing else is ready on its CPU; bounded by the grace below.
3. **The wait is bounded in the kernel.** Each TaskGroup record keeps a pressure record. A pool refusal at a group opens an episode there if none is open, or if the last refusal there is older than `QUIET` (250 ms: the waiters stopped coming, so the old episode is over). A refusal whose episode is younger than `GRACE` (2 s) waits; an older one ends the touching Process exactly as today. So with no policy service, or one that cannot act, behaviour degrades to today's after two seconds. `NO_MEMORY` is recorded at the root TaskGroup.
4. **Userspace learns of it by reading, not by a signal.** A new object-info topic on a TaskGroup, `DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1` (INSPECT), returns the group's refusal count, the age of its open episode and the count of refusals that expired. system-init already runs a 25 ms tick and already reads the jobs group's memory record; it reads the pressure record in the same tick. No new object kind, signal, wait source or syscall: a TaskGroup has no WAIT right today and a kernel-raised signal from the fault path would need T-free wake plumbing. 25 ms of latency against a 2 s grace is nothing. §11's "watermark signal" is the memory record init already reads (`usage`, `limit`, `free_pages`); init acts on a refusal, not before one, because a waiting toucher loses time and nothing else.
5. **The policy is system-init's.** When the jobs group or the root shows an open episode, init picks the job charged the most pages (ties: the newest job) and terminates its TaskGroup through the path `terminate` uses. Residents are never candidates: their groups are not under the jobs group. The job's result is classified `out-of-memory`, a new WRLJ classification (minor 4), so the shell says why. Init kills one job per episode and does not pick another until that job's cleanup is done and a refusal newer than the kill is seen.
6. **What the kernel reserves for the service:** nothing new. The resident reserve of M5 is that reserve: the jobs group's limit keeps jobs out of it, and init's own touches are charged above the jobs group.
7. **A parked fault and the stop rules (§8.5):** a waiting thread is in user mode or in the gate with no lock held, so a Stop reaches it as it reaches any thread that faults; nothing is parked.
8. **Kernel-internal allocations** (page tables, index nodes) inside a fault follow the fault: pool refusal, so wait. Inside a syscall they return the status as today.
9. **Syscalls do not wait.** `memory_object_commit`, a fill-in, an eager create and a map return `NO_RESOURCES` or `NO_MEMORY` to the caller as today and open no episode: the program asked for memory and is told there is none, which it can handle. Only a touch, which cannot be told, waits.
10. **The heuristic overcommit check.** An on-demand create of more pages than the machine has usable frames is refused with `NO_MEMORY`. Usable frames are the allocator's initial frames.
11. **Eager create's status.** The schema says backing exhaustion at create is `NO_MEMORY`; the code returns `NO_RESOURCES` (`primordial.rs`, `begin_backing`, `allocate_on_demand_backing`, `extend_backing`). The code follows the schema, unless a consumer in Wyrmroot or the SDK distinguishes the two for a create, in which case the worker stops and reports.

### 16.3 Kernel: the pressure record (new module `task/pressure.rs`, host-tested)

```rust
pub(crate) const GRACE_NS: u64 = 2_000_000_000;
pub(crate) const QUIET_NS: u64 = 250_000_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Pressure { since: Option<u64>, last: u64, refusals: u64, expired: u64 }

pub(crate) enum Verdict { Wait, Expire }

impl Pressure {
    /// One pool refusal at `now` (monotonic ns).
    pub(crate) fn refuse(&mut self, now: u64) -> Verdict;
    /// Age of the open episode at `now`; 0 when none is open.
    pub(crate) fn waiting_ns(&self, now: u64) -> u64;
}
```

`refuse`: when `since` is `None` or `now - last > QUIET_NS`, `since = now`. Then `last = now`, `refusals += 1`. `Expire` (and `expired += 1`) when `now - since >= GRACE_NS`, else `Wait`. `waiting_ns`: 0 when `since` is `None` or `now - last > QUIET_NS`; otherwise `max(1, now - since)`. All arithmetic saturating; a `now` earlier than `last` counts as equal. `TaskGroupRecord` gains `pressure: Pressure`, written only under T.

Tests: the first refusal opens and waits; refusals inside the grace wait; the first at or past the grace expires and so does each after it while they keep coming; a gap longer than `QUIET_NS` opens a new episode that waits; `waiting_ns` is 0 before any refusal and after a quiet gap, and at least 1 in an open episode.

### 16.4 Kernel: classifying a refusal

`TaskAuthority` gains `quota_refusers(tag, class, needed, usage) -> Refusers`, beside `admit_quota` and walking the tag as it does: `nearest: bool` (the first live limited group in the tag refuses) and the refusing groups after it (at most `MAX_LIMITED_ANCESTORS`). `admit_fault_charges` keeps its admission as it is and, on a refusal, the serve asks the refusers for both charges with the same `usage` closures the admission used (the second charge's shared-group sum included).

In `serve_user_page_fault`, where a refusal is today found not owed and returned as `Exhausted`:
- `NO_RESOURCES` with `nearest` set for either charge: `Exhausted`, as today.
- `NO_RESOURCES` otherwise: `refuse(now)` on every refusing group's record. Any `Expire`: `Exhausted`. Else the new outcome `UserPageFaultOutcome::Waiting`.
- `NO_MEMORY` (the commit and the table candidate): `refuse(now)` on the root TaskGroup's record; `Expire` is `Exhausted`, `Wait` is `Waiting`.

The order with the existing rules does not change: the windows are closed and admission retried first, then the owed rule, then this. `now` is the kernel's monotonic clock as the wait engine reads it; one read per refusal.

### 16.5 Kernel: the gate

`fault_gate_action` maps `Waiting` as it maps `Released`, with `reschedule` forced on: `Return { reschedule: true }`. In `native_runtime_user_page_fault`, a `Waiting` pass first pauses as `pause_before_termination_retry` does (IF clear, no lock held, this CPU's pending TLB shootdown serviced on every iteration: §10.16 F1 is the reason, and the pause must keep it), then takes the preemption path. If `prepare_preemption` requires an expired quantum or a pending request to switch, the worker finds the narrowest way to make a waiting thread yield to a ready one (the parked calls' `YieldCurrent` is the model) and reports what it used; a waiting thread must never hold T, P or S while it waits, and must still be stoppable. The step report counts a `Waiting` pass as its own `FaultPass`.

`fault_gate_action` is host-tested today; `Waiting` gets its arm and tests (authorised return, refused return).

### 16.6 Kernel: the info topic, the create check, the report

- *Schema* (`abi/schema/syscalls.toml`, then `xtask abi generate`): topic `DW_OBJECT_INFO_TASK_GROUP_PRESSURE_V1`, next free topic number, and

  ```
  DwTaskGroupPressureInfoV1 { size: u32, version: u32 = 1, refusals: u64, waiting_ns: u64, expired: u64, reserved: u64 = 0 }
  ```

  little-endian, 40 bytes, INSPECT on a TASK_GROUP handle, `WRONG_OBJECT_TYPE` otherwise, built beside `task_group_memory_info` in `handle/service.rs`. The schema's create documentation gains decision 10's refusal.
- *Create.* `memory_object_create_owned` refuses an on-demand create of more pages than `initial_frames()` with `NO_MEMORY`, before any admission; the manager exposes the figure. Host test at the boundary (equal admits, one more refuses).
- *Decision 11*, with a host test of an eager create that finds no frames.
- *Report.* One new line, `pressure waits=<n> expired=<n> episodes=<n>`, from counters the serve bumps; within 192 bytes at 17-digit values and in the record-length test. And §15.9's look: a line `t-longest call=<syscall number, or 0 outside a syscall> us=<n>` for the longest hold of T outside a step, so the next boots say which call holds it for 8 to 22 ms.

### 16.7 Wyrmroot

Built after the kernel lane, against its commit, with the Deepwyrm pin and fingerprint moved (`toolchain/versions.toml`, the three `rev`s in `Cargo.toml`) and the SDK repinned and rebuilt with it.

- *Runtime.* `wyrmroot_runtime::query_task_group_pressure`, beside `query_task_group_memory`.
- *Policy* (`userspace/system-init/src/oom.rs`, pure, host-tested): `choose(candidates: &[(JobId, charged_pages, launch_order)]) -> Option<JobId>`, the most pages, ties to the newest; and the episode state machine: `Idle`; on an open episode (`waiting_ns != 0` at the jobs group or at init's root group) choose and terminate, `Killing { job, refusals_at_kill }`; back to `Idle` when that job's cleanup is done; a new kill only when `refusals` has advanced past `refusals_at_kill` in an open episode. No candidate (no job, or every job already terminating): nothing, and the kernel's grace decides.
- *Wiring.* One call from the resident tick, after the job poll: two pressure reads; per-job memory reads only when an episode is open. The kill uses `terminate_task_group` and `commit_terminate` as the `Terminate` request does, and marks the job's record so its result is `out-of-memory`.
- *Protocol.* WRLJ minor 4 adds the classification `OutOfMemory`; wyrmsh prints `classification=out-of-memory`. A minor-3 peer never sees it (the versioning rule of `wyrmroot-launch-proto`).
- *Probe.* `bin/hello hog <mib>` maps one on-demand object, touches `<mib>` MiB a page at a time, prints `hog ok` and holds as the `hold-*` modes hold. The check starts hogs sized from the plan line the boot already prints, so that all but the last fit the jobs group and the last does not; then requires: exactly one job result `classification=out-of-memory`, and it is one of the earlier (larger) hogs; the last hog prints `hog ok`; the kernel's `pressure` line has `waits` above 0, `expired=0`; `usage-check mismatches=0`. The remaining hogs are terminated and the jobs group's usage returns to what it was before the probe.
- *Second probe, the fallback.* Not built in the guest: it needs init's policy off. The kernel's expiry is host-tested (§16.3, §16.4).

### 16.8 Order, checks, review

1. Kernel lane `m9-kernel` (Opus worker): §16.3 to §16.6, the four routine checks, and `dev-boot --check` plain, `--kvm`, `--kvm --smp` against Wyrmroot `7ab7ee3` with the pin check satisfied by a lane-local Wyrmroot repin if the fingerprint moves (it does). The coordinator reviews the diff against this section and re-runs every check.
2. Wyrmroot lane `m9-oom` (Opus worker): §16.7, fmt, clippy, unit tests, the three boots.
3. Independent security review of both diffs (CLAUDE.md §1): Opus, read-only, on the exact pair; the coordinator reviews as well (Mike, 2026-11-15).
4. SDK repin and rebuild, `dev-boot --check --sdk`.
5. Merge, record as built here, M9's exit.

### 16.9 Decided in Mike's place

Each is the coordinator's recommendation, built because Mike said not to stop; he can overturn any of them.
- §15.9's `t-lock` line is accepted as it is (1 to 4 bytes over only at 17-digit values).
- §15.9's look at the long hold is kept and built as the `t-longest` line (§16.6).
- A pool refusal waits by faulting again, with no blocked state (decision 2), and userspace polls (decision 4).
- `GRACE` 2 s, `QUIET` 250 ms.
- No strict commit-accounting mode: no platform asks for one, and it needs pages charged but not backed in every usage figure. If wanted it is a create flag that charges the object's whole size at create.
- No per-job OOM score: no launcher has one to give. The policy function takes candidates as a list so a score is one more field.
- Cleanup B follows M9; "later" (2 MiB user pages) follows Cleanup B as M10.

## 17. Cleanup B: design (2026-11-29)

§14's scope B, placed after M9 (§16.9). Every item the production kernel compiles and never uses is deleted, moved under `cfg(test)`, or kept with a reason beside it; then the production-active `allow(dead_code)` attributes come off, so the production warning gate fails on new dead code.

**The list is `Plans/DW2_CLEANUP_B_TRIAGE.md`** (422 lines): each of the 280 places of §14's forced-lint log with its definition, every reference, its class (D delete, T `cfg(test)`, K keep with a reason), the tests that go or move, the 196 `dead_code` attributes with which are active in production (97), and five work packages. It was made read-only by an Opus agent at Deepwyrm `461b028` from `.tmp/coord/cl-deadcode.log` and a reference scan; nothing was built. It is a reading, not a proof: the worker of each package runs the forced lint first (`--force-warn dead_code --force-warn unused_imports` on the production kernel, §14) and treats a disagreement between the lint and the triage as something to report, not to resolve silently. The five "multiple associated items" warnings did not name their members; the lint run confirms those sets.

**The five decisions the triage left** (§5 there), decided by the coordinator (Mike was away; §16.9's standing applies):
1. The unused `queue_mapping_releases` import in `adapters.rs`: deleted. An unused import guards nothing.
2. The q35 interrupt counters go with the terminal freeze. Tests that asserted counter values assert the lifecycle those counters stood for (masked, pending, acknowledged), or go when another test already asserts it; each is named in the worker's report.
3. The scheduler's preemption depth, which production reads and never raises: deleted (the depth, its mutators in scheduler and execution, its two errors, the check in the preempt path, the snapshot field, and the tests of the depth alone). The preempt path's `.text` changes; the change is the removed read and nothing else, shown by the diff of the function's disassembly.
4. The immutable boot-module chain (no production caller since DW0): deleted, with its role and backing kinds and their match arms; tests that used it as "an external backing" use `DeviceMmio`. If the ABI schema names the object kind, the schema is not touched: the kernel-internal chain goes and the worker reports the ABI name.
5. Constructors a compile-fail fixture names (`FrameRoleManager::from_boot_map`, `ObjectRegistry::release_creation`, the f13 fixtures' `prepare_suspend` forms, `PagingLock::acquire`, and the others §4.3 of the triage lists): kept, each with `#[allow(dead_code, reason = "...")]` naming the fixture. A compile-fail fixture is a behaviour test (CLAUDE.md §9). `LivenessEvent::QuantumExpired` is deleted and the enum's remaining variants keep their numbers by explicit discriminants, since host GDB reads them.

**Rules, as §14.1's, for every package.**
- A test is deleted only if everything it asserts is behaviour of the deleted item. A test that reaches live code through a deleted entry is pointed at the entry production uses, when one exists with the same contract; otherwise the entry moves under `cfg(test)`. A test the worker is unsure of is reported, not deleted.
- The production kernel's `.text` is compared before and after each package: identical for B, for C apart from decision 3, and for D apart from decision 4; for A and E, and for decisions 3 and 4, every difference is named function by function.
- The module-wide allow a package makes unnecessary comes off in that package, and the production build is then warning-free for that module with the lint not forced. An allow that covers only host-library or host-test dead code keeps or gains the condition `not(deepwyrm_production_product)`.
- `deepwyrm_integrated` is not touched (§14.1 part 3). Every compile-fail harness runs after every package.
- Lint ratchet rows only fall. No new `allow` without a reason string.
- A module that the deletions leave under 1,500 lines is not otherwise reorganised; this stage moves nothing for tidiness.

**Packages, in this order, one lane (`cleanup-b`), one Opus worker each, each committed by the coordinator before the next starts:** B syscall, C task, A device and time, D memory/object/handle/wait, E arch/boot/debug, as the triage's §6 bounds their files. After A and after E: `dev-boot --check` plain, `--kvm`, `--kvm --smp`. At the end: `xtask check`, `xtask test host`, the forced lint showing nothing but the K items, and the count of `dead_code` attributes left with what each covers.

**Exit.** The production kernel builds with `dead_code` and `unused_imports` not allowed module-wide anywhere, the K items each carry their reason, and the record names every deleted test with what it asserted.

### 16.10 M9 as built (2026-11-29)

Deepwyrm `e19f1c3` (merge of lane `m9-kernel`: `2f7f731`, `b4d7140`, `69715ff`), Wyrmroot `52972f9` (merge of lane `m9-oom`: `156e1bb`, `3534bca`, `29f2aeb`), SDK `8cf2258`. Opus workers built all three from the coordinator's briefs; the coordinator reviewed each diff, re-ran every check and booted. Every commit is unsigned: the signing key was locked. ABI fingerprint `8d99bc6afd7bbbfe7699219f39825e545f1546673e9e7b46a316773d0dc8c4fe`.

**Where the build differs from §16.2 to §16.8.**
- *The yield (§16.5).* "Reschedule forced on" cannot go straight into `prepare_preemption`: with no pending request it reports a stale quantum and the stationary path panics on that. A waiting touch does what `yield_parked_call` does: it pauses, services its quantum deadline, and switches only on a real request. So a waiting thread gives up the CPU when its quantum is spent, not at every refault. The return loops until arming a quantum reports no expiry, as the timer gate does (review finding 1).
- *The pause* is the waiting touch's own, 1,024 iterations, each servicing this CPU's TLB shootdown, so that a waiter takes T less often (review risk).
- *Nearest* is the first live group of the tag **that limits MEMORY_PAGES** (review risk: a tag names every group limited in any class).
- *Decision 11 is reversed.* Wyrmroot's `fragment` probe retries its eager create only on `NO_RESOURCES`. The code keeps `NO_RESOURCES` for a create that finds no frames (it can pass later) and the schema now says so; `NO_MEMORY` is only decision 10's create larger than the machine, which never passes later.
- *The report* also counts `waiting=` at the end of `fault-passes-other`.
- *The dev boot's jobs group.* One shell holds three jobs (`MAX_JOBS_PER_SHELL`), and three 512 MiB budgets cannot fill a 1,673 MiB jobs group. The dev boot's resident reserve is now 448 MiB (jobs limit about 1,481 MiB), the one range in which the fragmented probe still fits and three jobs fill the group. The product platform is unchanged.
- *The probe* starts two hogs of 508 MiB and one of 486 MiB; spawned jobs have no output stream, so the last hog is proved by its usage and by still running, not by a printed line. `on-demand-exhaust` commits twice its budget, not four times, since four times is now larger than the machine.
- *Init's state machine.* "Cleanup done" is the victim reaped and the launch settle pause over; a job with a cleanup bit set is never a candidate, and a refused policy terminate changes nothing (review finding 2).
- *WRLJ.* A WAIT carries its reader's minor, and init answers an older reader with `Authorized` in place of `OutOfMemory`.
- *Checks (§16.8 step 1).* The kernel worker did not boot; the boots came with the Wyrmroot lane.

**The toolchain, found on the way.** A host update on 2026-11-25 removed LLVM 22's `clang` and `lld` (`/usr/lib/llvm/22/bin`); the other LLVM 22 tools are still there. Deepwyrm's launcher had been taking `clang` from the inherited `PATH`, so it had silently used LLVM 23 since; Wyrmroot's fixed `PATH` failed outright. Both now take `clang` and `lld` from the project's own LLVM fork build (`.tmp/llvm-tc2-build`, 22.1.6), verified by sha256 as the SDK already verifies its clang, and nothing else from any other system LLVM directory. **Decided in Mike's place:** the fork build, not host LLVM 23. The alternative is to reinstall the LLVM 22 slot's clang and lld on the host and point back at it.

**Security review (CLAUDE.md §1).** Claude Opus, default effort, 2026-11-29, read-only, at Deepwyrm `2f7f731` (+`b4d7140`) and Wyrmroot `156e1bb`. No Critical, High or Medium finding. Three Low defects, all fixed (`69715ff`, `3534bca`): the waiting return dropped an expiry during the arm; `relieve` could leave cleanup bit 0 on a job it ended, which ends init at the reap; three compiled Python files were committed. Risks: the nearest-group rule and T contention by waiters (both changed, above); init itself as a waiter on `NO_MEMORY` has no frame reserve beyond M5's resident reserve and ends after the grace, no worse than before M9; a small job at a full pool can make init end the largest job, which is the policy. Found sound: the gate holds no lock while it waits and stays stoppable, syscalls never wait, the classification asks with the admission's own usage and fails closed, the info record is zeroed and shows only its own group, the create check runs before admission. The coordinator's own review of the diffs found nothing further.

**Checks, development tier.** On `69715ff` + `3534bca` (the merged trees are identical): Deepwyrm fmt, clippy (236 / 77), `kernel-check`, 1,692 host tests; Wyrmroot fmt, clippy, 1,324 unit tests; `dev-boot --check` one plain, one `--kvm`, three `--kvm --smp`. On the merged pair with the rebuilt SDK (`--sdk`): one plain, one `--kvm`, two `--kvm --smp`. Every boot passed with `records-dropped=0` and `usage-check mismatches=0`. In every boot init ended the newer of the two 508 MiB hogs as `out-of-memory`, the last hog got its pages, and the kernel reported one episode, 47 to 2,077 waiting passes and `expired=0`. The fallback (no policy, the grace expires) had host tests only; it is now booted in every check (§19.4).

**§15.9's long hold: looked at, closed as the host.** The `t-longest` line names the syscall of the longest hold of T outside a step. What the boots and a read-only trace of the code show:
- Holds of 8 to 31 ms appear under KVM in most `--smp` boots, in different calls (`task_group_terminate`, `clock_get`, none), with create, fill or map steps of 12 to 35 ms in the same boots; they come in sizes near 10, 20 and 30 ms.
- Nothing on the `task_group_terminate` path grows with the job: every loop is bounded by threads, CPUs, handles or one 512-entry finalize step, and in the boots with the long holds the longest finalize step was 54 µs.
- Preallocating guest RAM (`-mem-prealloc`, tried and reverted) lowered the worst from 30 to 34 ms to 16 to 21 ms and did not remove them.
- So the time is not kernel work. It is consistent with the host: a vCPU descheduled while it holds a lock, and host page-in of guest RAM for part of it. That is not shown from the host side.
The `t-longest` line stays. Reopened by a hold over 5 ms on hardware, or on a host where the vCPUs are pinned and idle.

**Decided in Mike's place, beside §16.9.** The fork-build toolchain (above); the dev boot's 448 MiB reserve; closing the long hold as the host; and what M9 does not have: a strict commit-accounting mode, a per-job score, a watermark that acts before a refusal, and candidates other than running shell jobs (a job the console launched itself is never chosen, and the kernel's grace decides for it).

## 18. M10: 2 MiB user pages for on-demand memory: design (2026-11-29)

§2's "later" row and limit L8, placed after Cleanup B (§16.9). Read at Deepwyrm `81552b3`. Sources: §6, §8, §12.3 to §12.12, §13.13 to §13.18, §15.4 to §15.7, §16; a read-only survey of what assumes 4 KiB leaves; and a read-only check of the coordinator's eight decisions against the code by an Opus planning agent, whose corrections are taken below and marked *(checked)*. Prior art: Linux transparent huge pages (fault-time allocation of an aligned 2 MiB page, fallback to base pages, splitting on partial unmap), as generally known; not read again.

**Why it is worth building, in time.** One job's first touch costs about 1.1 µs a page (§15.9), most of it the fault itself. A 2 MiB serve is one fault and one 2 MiB zeroing (91 µs for a 2 MiB commit step, §15.6), about 0.2 µs a page, and 512 times fewer page-table leaves and TLB entries afterwards. The estimate is checked by `touch-loop` at step 3; if a stream is not at least twice as fast a page, the stage is stopped and recorded as not worth its code.

### 18.1 Decisions

1. **Scope.** On-demand MemoryObjects only: that is what the SDK maps for every large allocation, and they are the objects that never hold a run today. Eager objects, `memory_object_commit` and fill-in stay 4 KiB.
2. **When a touch is served with 2 MiB.** A first touch reaching the serve under T, in a mapping that is not executable *(checked: demoting an executable large leaf is the iTLB-multihit class; heaps are NX)*, where the 2 MiB slot around the address lies wholly inside the mapping and the object, the address and the object offset agree modulo 2 MiB, no page of the slot is committed, this address space's page-directory entry for the slot is 0, an order-9 block is free, and both charge tags admit the 512 pages and the tables. Otherwise the touch is served exactly as today. A 2 MiB attempt never waits, never fails a touch and never records a refusal: its admission does not set `refused` and does not touch a pressure record (§16), so M9 sees only the 4 KiB path's refusal.
3. **Representation** *(checked; the coordinator's first form, a run recorded above the leaf with no leaf node, would change every index walk and make demotion need a frame inside a path that panics on an index error)*. The slot keeps its leaf node, and its 512 entries name one run, as entries under an eager root already do. Under an on-demand root an entry is one page at its place, or the *large run*: 512 pages, at a place that is a multiple of 512, physically 2 MiB-aligned, one role slot. Charged 512 pages plus its nodes.
4. **Demotion is clearing the leaf** *(checked; a split into a pre-filled page table cannot go through the D7 journal, whose plans are four entries ending in a PT leaf over zeroed candidate tables, and writing it elsewhere would be a third page-table writer)*. Any publish that changes any page of a slot mapped by a large leaf (partial or whole unmap, partial or whole protect) clears the page-directory entry in the same journal, with the shootdown the operation already makes. What remains mapped refaults at 4 KiB through the existing serve of a committed page whose leaf is absent. It needs no frame and cannot fail. The pin span of such a publish is widened to the slot, since translations outside the changed pages go away.
5. **The index is split only by a decommit of part of a run** (release on unmap): the run's record narrows to its first page, 511 single-page slots are occupied, and the entries are rewritten. Role slots always exist (one per allocator page); it checks first and, if it cannot, skips the run and counts it. A decommit covering the run frees it whole. Mappings elsewhere, at another alignment or in another address space, read the run through the object and need nothing.
6. **An already-committed large run is mapped as one large leaf** when a touch finds its slot qualifying and the page-directory entry 0 (after a whole-slot protect, or in a second address space). That is not promotion: 4 KiB pages are never merged. No compaction: in fragmented memory there is no order-9 block and the touch is 4 KiB.
7. **A stream ends up on large leaves.** The fast and shared serves need no change: at an untouched slot the page-directory entry is 0 and they decline for tables, as they do on a large leaf. What would spoil the next slot is the commit ahead, so a 2 MiB serve opens or tops up no window and commits nothing ahead, and a 4 KiB serve's commit ahead stops at the next slot boundary when that slot qualifies.
8. **Addresses.** `address_region_map` without FIXED, for an on-demand object of 2 MiB or more that is not mapped executable, first looks for a gap at an address agreeing with the object offset modulo 2 MiB, then falls back to today's search. FIXED is unchanged. No ABI change.
9. **Known limit, accepted:** unmap never frees page tables, so a slot whose addresses were once served at 4 KiB keeps its page table and is served at 4 KiB again when those addresses are reused. Counted in the report (`fallback-tables`).
10. **Zeroing** 2 MiB happens in the serve's hold, as a commit step already does in one hold of T and P; it is inside today's longest holds.

### 18.2 Design by file

Paths under `kernel/src/`. New code goes in new files where the file named is past 1,500 lines.

- **`memory/physical/buddy.rs`, `memory/physical.rs`.** `Buddy::allocate_aligned(ranges, order)`: the first `2^order` pages of a block of at least that order (blocks are aligned by absolute page number). `PhysicalFrameAllocator::allocate_aligned_run(order)` (buddy phase only) and `has_free_order(order)`. Not through `take_run`, which takes less than asked.
- **`memory/frame_roles/large.rs`** (new). `LARGE_PAGES = 512`. `EntryRule { Page, EagerRun, PageOrLarge }` replaces the entry check's `run: bool`. `large_slot_cost(backing, first_page) -> Result<Option<u64>>`: on-demand roots, an aligned slot inside the object, `None` if any entry of its leaf is set, else 512 plus the missing nodes down to the leaf. `commit_large(backing, first_page)`: all or nothing: the nodes, then one aligned run with one `ObjectPage` slot over 512 pages, zeroed through a new `IndexMemory::zero_run`, then the nodes linked and the 512 entries written. `split_large(backing, first_page)`: decision 5, infallible after its check, with `narrow_record` in `slot.rs`/`manager.rs` (same start, shorter range). `large_run_at(backing, page)` for the journal and the serve.
- **`memory/frame_roles/index.rs`.** `index_count` returns slots and frames (a large run is 1 and 512); weights use frames, `check_indexes` uses slots. Commit, cost and resolve use `PageOrLarge` under on-demand roots; a page inside a run is committed. `decommit_on_demand_range` and `release_index_step` free a large run whole, or split it (decision 5).
- **`arch/x86_64/mm/mod.rs`.** `leaf_entry_large`, `decode_large_leaf` (present, PS, bits 12 to 20 zero, aligned), `MutationPlan::leaf_level`, and on `PageTableRoot`: `map_large_page` (entry expected 0, at most two new tables), `clear_large_page`, `large_leaf_at`, `missing_tables_large`. `present_leaf_entry` and `walk_leaf` still refuse a PS entry; callers ask `large_leaf_at` first.
- **`arch/x86_64/mm/journal.rs`, `journal/large_leaf.rs`** (new). `authorize_large_leaf(backing, object_offset, physical_start)`: the object's run there starts at `physical_start` and is 512 pages. A large plan is three entries, its leaf mutation in a page directory of this root, its replacement a large leaf or 0, its authorisation rechecked at commit. Its invalidation is the slot's base page.
- **`journal/touched_leaf.rs`.** `TouchedLeaf::Large { frame, entry }`. Required, not optional: today a second CPU's touch of a slot another CPU just served would get an error there and end the Process.
- **`journal/publisher.rs`.** Decision 4: at a slot's first page or a changed stretch's first page, `large_leaf_at`; a leaf found is cleared in the batch's journal and the per-page loop then finds those leaves absent. `changed_span` widens to the slot at either end. A whole-mapping unmap clears large leaves without candidates (the teardown unmap panics on error and must never get one from a large leaf).
- **`activation/user_access.rs`, `activation/large_serve.rs`** (new). `walk_user_leaf` takes a present PS entry at level 1 as the leaf, with permissions ANDed down the walk as now and the physical address the base plus the offset in the slot. `commit_fault_window_ahead` gains a clip. The session's `large_serve_plan`, `commit_large`, `publish_large_leaf` live in the new file.
- **`activation/retiring_root.rs`.** A PS entry in a page directory is read and skipped (it owns no table). In a PDPT it stays an error.
- **`activation/primordial.rs`, `serve_user_page_fault`.** Before the 4 KiB commit cost, only when the serve is a fault's (not a fill-in's): eligibility (decision 2), admission without recording, `commit_large` and `record_charged_pages`, tables from candidates, the leaf through the journal; `TouchedLeaf::Large` matching is `AlreadyPresent`; decision 6. Then no window and no commit ahead. Anything short of that falls through to today's code unchanged, with the clip of decision 7.
- **`memory/address_region/region.rs`.** Decision 8, a `large_hint` to `map_anywhere_with_room`.
- **`arch/x86_64/step_report.rs`.** `fault-large served= mapped= cleared= split= split-skipped=` and `fault-large-fallback block= quota= committed= tables= shape=`, each within a record at 17 digits.

### 18.3 Invariants a reviewer checks

- I1. A large user leaf exists only where its slot lies wholly in one on-demand, non-executable mapping of that address space with one protection, the address agrees with the object offset modulo 2 MiB, and the object's entries for the slot all name one 512-page, physically aligned run.
- I2. Every publish that changes any page of such a slot clears the leaf in the same journal, and its pin span covers the slot.
- I3. An on-demand entry is one page at its place or the large run, nothing else.
- I4. An object's weight is its committed frames (a run counts 512), its nodes and its window credit, after every operation; `usage-check` stays at 0 mismatches.
- I5. A 2 MiB attempt that is refused sets no `refused` and touches no pressure record.
- I6. The clear and the split take no frame; a whole-mapping unmap and the release path never fail on a large leaf or run.
- I7. A PS bit in the user half is accepted at page-directory level only; the kernel half and PDPT level are unchanged.
- I8. No 2 MiB serve under a fill-in; no window or commit ahead after one.

### 18.4 Steps

Each leaves the kernel working, and no large leaf is reachable before every path handles one.
1. *Index and allocator* (`large.rs`, the buddy's aligned take, counts, decommit, split, release). No caller makes a large run. Host tests: aligned allocation refused with only order-8 blocks free; `commit_large` all or nothing when a node cannot be taken; cost with one committed page and with an emptied leaf; resolve inside a run; split then a three-page decommit with weights compared; split without free slots (skipped, no panic); release across a mixed index; `check_indexes` after each.
2. *Large-leaf plumbing with no producer* (`mm/mod.rs`, the journal's large plan, `TouchedLeaf::Large`, `walk_user_leaf`, `retiring_root`, the publisher's clear and span, the report fields). Host tests: map, clear and find a large leaf in the host model; plans refused (in a PT, in a PDPT, misaligned, unauthorised, a mismatched run); the walk's offset; partial and whole unmap and protect over a large leaf (cleared, others untouched, a pin in the other half refuses); undo after a failed later batch; two address spaces on one object; teardown with large leaves. **Independent security review here:** a new journal plan kind and a new leaf decode.
3. *The serve, decision 6, the clip, the alignment* and Wyrmroot's probe: `touch-loop` reports large serves; a new `hello large` streams 64 MiB, unmaps part of a slot, protects half of another, touches both again, and the check requires `fault-large served` near the mapping's slot count, `cleared` above 0, `usage-check mismatches=0`. The time test of this section's first paragraph.
4. *Security review of the stage* and the three boots, then the record.

### 18.5 M10 as built (2026-11-29)

Deepwyrm `56a6767` (merge of lane `m10-large`: `4995539`, `bc552fb`, `a600f02`, `c1bbac3`), Wyrmroot `7f6c11c` (merge of lane `m10-probe`: `f5d34aa`, `8b2f242`). Opus workers built each step from the coordinator's briefs; the coordinator reviewed the reports and the critical diffs, re-ran every check and booted. Unsigned: the signing key was locked. No ABI change.

**The time test of §18.** Median first touch, ns a page, `touch-loop` 64 MiB under KVM: one stream 45 to 68 against 1,135 to 1,171 before; three streams at once 195 to 299 against 2,953 to 3,001. The bar was twice as fast; it is about twenty times. A run that cannot be served large (`touch-loop … unaligned`, added for the check) is 1,199 to 1,202: that was first recorded as 3 to 5% above the figure before M10; it is not (§19.4): the two figures came from different sets of boots. The committed-first run is unchanged at about 1,030, and is now the slow way to get memory.

**Where the build differs from §18.1 to §18.4.**
- The 2 MiB attempt runs after the serve's own walk finds no tables, not before the commit cost, so a fall-through shares the walk and changes nothing.
- A publish that fails after the run is committed leaves the run committed and charged with no leaf; the touch returns and its retry maps the run (decision 6), or is served at 4 KiB from it. Nothing panics.
- Decision 8 is decided inside the gap search, by the room asked for (2 MiB or more), not passed in as a hint.
- The clip of decision 7 also requires a free order-9 block.
- A single-batch publish that clears a large leaf holds the widened span itself (the pin tracker reserves only invalidated pages, and a clear invalidates one).
- `large_leaf_at` reports no large leaf below a supervisor-only table: the bootstrap root keeps supervisor entries in its low half where the AP trampoline was, and the stricter walk would have failed on them in a teardown unmap, which panics on error.
- `commit_large` and `split_large` report "not done" by value (`None`, `false`), and a skipped split is counted in the manager.
- The report's lines live in `step_report/large.rs`; `cleared` counts publisher clears and not the leaves a teardown removes.

**What M10 does not do, each decided by the coordinator in Mike's place.**
- *`memory_object_commit` and fill-in stay 4 KiB.* Only probes call commit. When a caller appears, a commit of an aligned slot commits a large run, which decision 6 then maps; a few lines.
- *No promotion and no compaction* (§18.1 decision 6): a slot once served at 4 KiB stays 4 KiB, and addresses once served at 4 KiB keep their page table (decision 9). In the check boots 393 to 790 touches fell back for that reason against 1,460 to 1,868 served large.
- *A sparse toucher is charged 512 pages a slot.* It stays inside its own budget, but fills the jobs group up to 512 times faster than its touches, and M9 then ends the largest job. That is how Linux's transparent huge pages behave by default; a per-mapping opt-out would be a map flag.
- *Executable and eager mappings are never large.*

**Security reviews (CLAUDE.md §1).** Claude Opus, default effort, 2026-11-29, read-only. Steps 1 and 2 at `bc552fb` (diff from `9a50fc0`), on a pinned tree: no confirmed defect; two risks (the widened pin span, scheduled in §9; the strict walk under supervisor tables, fixed in step 3) and seven requirements on the serve. Step 3 at `c1bbac3` with Wyrmroot `f5d34aa`: no confirmed defect; all seven requirements met; accounting, zeroing before the run is linked, eligibility under T and exclusive P, the gap search and the clip found sound; two Low gaps in the check, both fixed in `8b2f242` (the 4 KiB stream path had lost its coverage; fresh large pages were never read for zero).

**Checks, development tier.** On `c1bbac3` + `f5d34aa`: Deepwyrm fmt, clippy (230 / 77), `kernel-check`, 1,709 host tests; Wyrmroot fmt, clippy, 1,338 unit tests; `dev-boot --check --sdk` one plain, one `--kvm`, three `--kvm --smp`, each with `records-dropped=0` and `usage-check mismatches=0`. The worker booted `8b2f242` once plain, once `--kvm`, twice `--kvm --smp`. No host test reached the live serve (`serve_large` and its glue) at this point (its sequence is host-tested since §19.4); the boots and `hello large` do: 64 MiB streamed, read for zero and read back through two mappings, part of a slot unmapped, half of another protected, a write to the protected half faulting at the expected address, usage back where it was.

## 19. Cleanup B as built, and where the plan stands (2026-11-29)

### 19.1 Cleanup B as built

Deepwyrm `50b3be7`: packages B, C, A and D merged as `487be0b` (lane commits `bb89a5f`, `32c2052`, `5772a51`, `c939fb4`), package E as `50b3be7` (`d458fc2`). One Opus worker a package, each from the triage and §17's rules; the coordinator committed each and checked the lane after A, D and E. Unsigned.

- *The exit holds.* The production kernel builds warning-free with no module-wide `dead_code` or `unused_imports` allow anywhere. Fourteen production-active allows are left, each on one item with its reason: ten `dead_code` (nine items a compile-fail fixture names and one function only they reach) and four `unused_imports` (re-exports the fixtures name). The forced lint shows those and three functions reached only from them. Host-library and host-test builds, which each link a subset, keep 151 allows conditional on `not(deepwyrm_production_product)`.
- *What went.* About 290 items deleted and about 370 moved under `cfg(test)` across the five packages; about 4,200 lines removed. Whole mechanisms: the synchronous syscall entries, `task/termination.rs`, the scheduler's preemption depth and migration-exclusion fixture, the q35 terminal freeze with its counters, the immutable boot-module chain, the smp layout model, the stop-completion chain, and the `cfg(not(deepwyrm_dw1e_platform))` arms no build compiled.
- *Tests.* 19 deleted, each asserting only what was deleted (eight of the termination arena, one of the depth, two of the migration exclusion, four of the freeze, three of the module chain and `into_owned`, one of the smp layout). About 25 repointed or trimmed to the live rule they also asserted; each is named in its package's commit message. Kernel host tests: 1,708.
- *The triage against the lint.* The lint was the fact. It disagreed in about twenty places: items a later test used, items a fixture named that the triage missed, and items that died only once an earlier package's callers went. Each is in the package's commit message.
- *`.text`.* 1,597,981 bytes before package B (at `e19f1c3`), 1,562,701 after D; with M10 merged, 1,595,981 before E and 1,580,397 after. It was not byte-identical in any package, against §17's expectation: a never-constructed enum variant still compiles its arms, and removing a field moves offsets in every function that touches the struct. Each package attributed its differences function by function at one codegen unit by putting each change back; at the production's sixteen units the partitioning shifts and is not explainable that way.
- *Lint ratchet:* `undocumented_unsafe_blocks` 236 to 230; `wildcard_enum_match_arm` 77.
- *Checked* by the coordinator, development tier: fmt, clippy, `kernel-check` and the host tests after A, D and E; `dev-boot --check` plain, `--kvm` and `--kvm --smp` after A, `--kvm --smp` after D, plain and `--kvm` after E.

### 19.2 The final trees

Deepwyrm `50b3be7`, Wyrmroot `7f6c11c`, SDK `8cf2258`. Wyrmroot and the SDK pin Deepwyrm `e19f1c3`; the ABI fingerprint has not moved since (`8d99bc6a…`), so the pairing check accepts the final kernel and no repin was made. One `dev-boot --check --kvm --smp --sdk` of the three together passed (`.tmp/dev-boot/1796007096510424190`): `usage-check mismatches=0`, `records-dropped=0`, one out-of-memory episode with no expiry, 1,868 large serves in the first boot, one stream's first touch at a median of 51 ns a page and the 4 KiB run at 1,248.

### 19.3 Where the plan stands

Built at the development tier: M1 to M10 and Cleanup B. §1's limits L1 to L8 each have their stage.

*Not done, and why.*
- No milestone-tier run of any DW2 stage: the plan names no freeze, and Mike has not called one.
- Nothing from 2026-11-29 is signed (the key was locked) or pushed. Re-signing changes Deepwyrm's hashes, and Wyrmroot and the SDK pin `e19f1c3` by hash, so the re-signing pass ends with a repin of both to the re-signed commit.
- Compaction (§12.12) stays unbuilt by Mike's decision; M10 did not reopen it, because a touch that finds no 2 MiB block is served at 4 KiB.
- Scheduled outside this plan, in root [`TOOLCHAIN_PLAN.md`](../../plans/toolchain/TOOLCHAIN_PLAN.md) step 3 with threads: the two-thread probes, the arena lock, and M10's widened pin span (§9).

*For Mike: what the coordinator decided in his place on 2026-11-29.* §16.9 and §16.10 (M9: a pool refusal waits by faulting again and init polls; grace 2 s, quiet 250 ms; no strict commit accounting, no per-job score, no early watermark action; only running shell jobs are candidates; the dev boot's 448 MiB reserve; clang and lld from the project's LLVM fork build, not host LLVM 23; the long lock holds closed as the host; the `t-lock` line accepted). §17 (Cleanup B's five decisions, most visibly deleting the preemption depth and the boot-module chain). §18.1 and §18.5 (M10: on-demand objects only; demotion by clearing; commit and fill-in stay 4 KiB; a sparse toucher is charged 512 pages a slot; no promotion).

### 19.4 The items §16.10, §18.5 and §19.3 left open, closed (2026-11-29)

Mike, 2026-11-29: "if you've left issues open, you werent done." Deepwyrm `344771e` (merge of lane `m10-close`, `4f654b4`), Wyrmroot `d9bbda3` (merge of lane `m9-expiry`, `45c4cf7`); Opus workers from the coordinator's briefs, reviewed and committed by the coordinator; unsigned.

- *The 4 KiB first touch after M10: not slower.* §18.5 compared an `unaligned` run after M10 with an aligned run from an earlier set of boots. The same 4 KiB serve on the kernel before M10 (`487be0b`) and on `2c56171`, three `--kvm --smp` boots each: 1,196, 1,202, 1,243 against 1,195, 1,233, 1,192 ns a page; the fast serve's mean 976 to 1,095 against 1,039 to 1,041. Nothing was changed. Earlier boots of kernels before M10 already span 1,135 to 1,273.
- *The 2 MiB serve's sequence is host-tested.* What follows `large_serve_plan` is `serve_large_plan` over `LargeServeOps`, and a leaf's publish is `publish_with_candidates` over `LeafCandidates`; the live serve implements both with the calls it made before, in the same order. Ten tests assert the calls, their order and the outcome for each path: served, unpublished (the run stays charged, no tables recorded), committed, block, mapped, a failed map, each fallback reason, the levels asked for 0 to 2 tables, and every candidate recycled at each failure. Kernel host tests: 1,718.
- *The grace expiry is booted.* The platform configuration's reserved word at offset 12 is the out-of-memory policy (0 init, 1 the kernel; minor version 1, a minor-0 file read only with the word 0, any other value refused). Under the kernel's policy `oom::relieve` reads nothing and ends nothing. `dev-boot --check` builds a second image that differs in that word alone and boots it second; there the same three hogs run, nobody is terminated, and the check requires the last hog to end by itself as `resource-policy` no sooner than the grace, the two earlier hogs still holding their pages, and the kernel's `pressure` line to show an expiry. `xtask product` is unchanged. It adds about 3 to 5 s to a check.
- *Init is never a waiter* (the M9 review's risk): §9's row.
- *The long holds, from the host.* One `--kvm --smp` boot with a sampler on QEMU's threads: 2,119 to 3,822 involuntary switches a QEMU process, so the host does preempt them. How long a preempted thread waited cannot be read here: the host has scheduler statistics off and tracepoints need privilege. In that boot the longest hold of T outside a step was 3.1 ms. §16.10's closure and its reopening rule stand; `sysctl kernel.sched_schedstats=1`, which is Mike's to run, would let the wait be read directly.
- *§9* is brought up to date: eleven rows still named M5 or M8 as their stage though those stages closed them; each now says how.

**Checks, development tier.** Deepwyrm: fmt, clippy (230 / 77), `kernel-check`, 1,718 host tests. Wyrmroot: fmt, clippy, 1,352 unit tests; in its lane one plain boot, one `--kvm`, two `--kvm --smp`. The merged pair once, `--kvm --smp --sdk` (`.tmp/dev-boot/1796009149427791946`): passed, `usage-check mismatches=0`, `records-dropped=0`; first boot `pressure waits=562 expired=0 episodes=1`, second boot `expired=1`, the last hog gone 2.3 s after its spawn; one stream 43 ns a page, the 4 KiB run 1,158.

**What is left, and where.** Nothing in this plan. Outside it: root [`TOOLCHAIN_PLAN.md`](../../plans/toolchain/TOOLCHAIN_PLAN.md) step 3 (threads) carries the two-thread probes, the arena lock and the widened pin span. The decisions of §19.3 made in Mike's place are his to overturn.
