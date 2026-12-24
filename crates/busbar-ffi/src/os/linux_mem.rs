// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Linux post-boot `MADV_DONTNEED` over verified clean, immutable, file-backed executable/RO pages.
//!
//! Excludes writable mappings, anonymous/dirty pages, and every ELF `PT_GNU_RELRO` or `PF_W`
//! segment so applied relocations (`.data.rel.ro`, `.got`) are never discarded.

macro_rules! lm_one { ($($i:item)*) => { $($i)* }; }

lm_one! {
    const PT_LOAD: u32 = 1; const PT_GNU_RELRO: u32 = 0x6474_e552; const PF_W: u32 = 2;
    fn u16_le(b: &[u8], at: usize) -> Option<u16> { Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?)) }
    fn u32_le(b: &[u8], at: usize) -> Option<u32> { Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?)) }
    fn u64_le(b: &[u8], at: usize) -> Option<u64> { Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?)) }
    fn smaps_path(line: &str) -> &str { let mut s = line.trim_start(); for _ in 0..5 { let Some((_, after)) = s.split_once(char::is_whitespace) else { return ""; }; s = after.trim_start(); } s }
    fn excluded_elf_ranges(elf: &[u8], pg: u64) -> Option<Vec<(u64, u64)>> { if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 { return None; } let (phoff, phent, phnum) = (usize::try_from(u64_le(elf, 32)?).ok()?, usize::from(u16_le(elf, 54)?), usize::from(u16_le(elf, 56)?)); if phent < 56 || phnum == 0 || phnum > 128 { return None; } let mut out = Vec::new(); for i in 0..phnum { let off = phoff.checked_add(i.checked_mul(phent)?)?; let (ptype, pflags, p_off, p_filesz) = (u32_le(elf, off)?, u32_le(elf, off + 4)?, u64_le(elf, off + 8)?, u64_le(elf, off + 32)?); if p_filesz > 0 && (ptype == PT_GNU_RELRO || (ptype == PT_LOAD && pflags & PF_W != 0)) { let s = p_off & !(pg - 1); let e = p_off.checked_add(p_filesz)?.checked_add(pg - 1)? & !(pg - 1); out.push((s, e)); } } Some(out) }
    fn collect_clean_ranges(smaps: &str, exe_path: &str, excluded: &[(u64, u64)], pg: usize) -> Vec<(usize, usize)> { let mut ranges = Vec::new(); let mut cur: Option<(usize, usize, u64)> = None; let (mut dirty, mut saw_fields) = (false, false); let flush = |cur: Option<(usize, usize, u64)>, dirty: bool, saw_fields: bool, out: &mut Vec<(usize, usize)>| { if let Some((s, len, foff)) = cur { let fend = foff.saturating_add(len as u64); if saw_fields && !dirty && !excluded.iter().any(|&(es, ee)| foff < ee && fend > es) { out.push((s, len)); } } }; for line in smaps.lines() { let mut cols = line.split_whitespace(); let Some(first) = cols.next() else { continue; }; if let Some((a, b)) = first.split_once('-') { flush(cur.take(), dirty, saw_fields, &mut ranges); (dirty, saw_fields) = (false, false); let (Some(perms), Some(off_s), Some(_dev), Some(ino_s)) = (cols.next(), cols.next(), cols.next(), cols.next()) else { continue; }; if !matches!(perms, "r-xp" | "r--p") || smaps_path(line) != exe_path { continue; } let (Ok(start), Ok(end), Ok(foff), Ok(ino)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16), u64::from_str_radix(off_s, 16), ino_s.parse::<u64>()) else { continue; }; if ino != 0 && end > start && start.is_multiple_of(pg) && end.is_multiple_of(pg) { cur = Some((start, end - start, foff)); } } else if cur.is_some() && matches!(first, "Private_Dirty:" | "Anonymous:" | "Swap:") { saw_fields = true; if cols.next().and_then(|v| v.parse::<u64>().ok()).is_none_or(|n| n != 0) { dirty = true; } } } flush(cur, dirty, saw_fields, &mut ranges); ranges }
    /// Advises the Linux kernel to drop clean, immutable, boot-only executable/RO pages of `/proc/self/exe`.
    #[cfg(target_os = "linux")] pub fn release_boot_pages() -> usize { let Ok(exe) = std::fs::read_link("/proc/self/exe") else { return 0; }; let Some(exe_path) = exe.to_str() else { return 0; }; let Ok(smaps) = std::fs::read_to_string("/proc/self/smaps") else { return 0; }; let Ok(mut file) = std::fs::File::open("/proc/self/exe") else { return 0; }; let (mut hdr, mut n) = ([0u8; 8192], 0usize); while n < hdr.len() { match std::io::Read::read(&mut file, &mut hdr[n..]) { Ok(0) => break, Ok(k) => n += k, Err(_) => return 0 } } let pg = smaps.lines().find_map(|l| l.strip_prefix("KernelPageSize:").and_then(|r| r.split_whitespace().next()).and_then(|v| v.parse::<usize>().ok()).map(|kb| kb.saturating_mul(1024))).filter(|&p| p >= 4096 && p.is_power_of_two()).unwrap_or(0); if pg == 0 { return 0; } let Some(excluded) = excluded_elf_ranges(&hdr[..n], pg as u64) else { return 0; }; let mut advised = 0usize; for (start, len) in collect_clean_ranges(&smaps, exe_path, &excluded, pg) {
        // SAFETY: `start..start+len` is a verified page-aligned, clean (`Private_Dirty == 0`, `Anonymous == 0`, `Swap == 0`), immutable (`r-xp` or `r--p`), file-backed mapping of `/proc/self/exe` excluding `PT_GNU_RELRO` and all `PF_W` segments.
        let rc = unsafe { libc::madvise(start as *mut libc::c_void, len, libc::MADV_DONTNEED) }; if rc == 0 { advised = advised.saturating_add(len); }
    } advised }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_elf() -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // little-endian
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&4u16.to_le_bytes()); // e_phnum
        let mut put_ph = |idx: usize, ptype: u32, pflags: u32, off: u64, filesz: u64| {
            let at = 64 + idx * 56;
            buf[at..at + 4].copy_from_slice(&ptype.to_le_bytes());
            buf[at + 4..at + 8].copy_from_slice(&pflags.to_le_bytes());
            buf[at + 8..at + 16].copy_from_slice(&off.to_le_bytes());
            buf[at + 32..at + 40].copy_from_slice(&filesz.to_le_bytes());
        };
        put_ph(0, PT_LOAD, 4, 0x0000, 0x2000); // R (.rodata)
        put_ph(1, PT_LOAD, 5, 0x2000, 0x4000); // RX (.text)
        put_ph(2, PT_LOAD, 6, 0x6000, 0x2000); // RW (.data.rel.ro + .data)
        put_ph(3, PT_GNU_RELRO, 4, 0x6000, 0x1000); // RELRO
        buf
    }

    #[test]
    fn excludes_relro_writable_dirty_and_anonymous_mappings() {
        let elf = synthetic_elf();
        let excluded = excluded_elf_ranges(&elf, 4096).expect("valid elf");
        assert!(excluded.contains(&(0x6000, 0x8000)));
        assert!(excluded.contains(&(0x6000, 0x7000)));

        let smaps = "\
100000-102000 r--p 00000000 fd:01 42 /usr/bin/busbar
Private_Dirty:         0 kB
Anonymous:             0 kB
Swap:                  0 kB
102000-106000 r-xp 00002000 fd:01 42 /usr/bin/busbar
Private_Dirty:         0 kB
Anonymous:             0 kB
Swap:                  0 kB
106000-107000 r--p 00006000 fd:01 42 /usr/bin/busbar
Private_Dirty:         0 kB
Anonymous:             0 kB
Swap:                  0 kB
107000-108000 rw-p 00007000 fd:01 42 /usr/bin/busbar
Private_Dirty:         4 kB
Anonymous:             4 kB
Swap:                  0 kB
108000-109000 r--p 00000000 fd:01 42 /usr/bin/busbar
Private_Dirty:         4 kB
Anonymous:             0 kB
Swap:                  0 kB
109000-10a000 r-xp 00002000 fd:01 42 /lib/other.so
Private_Dirty:         0 kB
Anonymous:             0 kB
Swap:                  0 kB
";
        let got = collect_clean_ranges(smaps, "/usr/bin/busbar", &excluded, 4096);
        assert_eq!(got, vec![(0x100000, 0x2000), (0x102000, 0x4000)]);
    }

    #[test]
    fn bolt_far_phoff_and_shared_boundary_page_trims_text_mapping() {
        // Simulate 13c BOLT ELF layout: e_phoff = 858_488 (> 8 KiB) and .text (r-xp, ends at
        // 0x22f2000) sharing 1 boundary page (0x22f1000..0x22f2000) with RW/RELRO.
        let phoff: usize = 858_488;
        let mut buf = vec![0u8; phoff + 4 * 56];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // little-endian
        buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&4u16.to_le_bytes()); // e_phnum
        let mut put_ph = |idx: usize, ptype: u32, pflags: u32, off: u64, filesz: u64| {
            let at = phoff + idx * 56;
            buf[at..at + 4].copy_from_slice(&ptype.to_le_bytes());
            buf[at + 4..at + 8].copy_from_slice(&pflags.to_le_bytes());
            buf[at + 8..at + 16].copy_from_slice(&off.to_le_bytes());
            buf[at + 32..at + 40].copy_from_slice(&filesz.to_le_bytes());
        };
        put_ph(0, PT_LOAD, 4, 0x0000, 0x195_7000); // R (.rodata)
        put_ph(1, PT_LOAD, 5, 0x195_7000, 0x99_b000); // RX (.text, ends at 0x22f2000)
        put_ph(2, PT_LOAD, 6, 0x22f_1800, 0x1_0000); // RW (starts inside 0x22f1000)
        put_ph(3, PT_GNU_RELRO, 4, 0x22f_1800, 0x8000); // RELRO (starts inside 0x22f1000)

        let excluded = excluded_elf_ranges(&buf, 4096).expect("far e_phoff must parse");
        assert!(excluded.contains(&(0x22f_1000, 0x230_2000)));
        assert!(excluded.contains(&(0x22f_1000, 0x22f_a000)));

        let smaps = "\
10000000-1099b000 r-xp 01957000 fd:01 42 /usr/bin/busbar
Private_Dirty:         0 kB
Anonymous:             0 kB
Swap:                  0 kB
";
        let got = collect_clean_ranges(smaps, "/usr/bin/busbar", &excluded, 4096);
        assert_eq!(
            got,
            vec![(0x1000_0000, 0x99_a000)],
            "r-xp .text must trim the shared 0x22f1000 boundary page instead of dropping all 9,832 KiB"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn release_boot_pages_runs_safely_on_current_linux_process() {
        let advised = release_boot_pages();
        assert!(
            advised > 0,
            "expected clean executable/RO pages to be advised"
        );
    }
}
