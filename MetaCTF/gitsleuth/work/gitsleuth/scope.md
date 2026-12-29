# Case Scope

## meta
- case_id: gitsleuth
- created: 2026-09-25T05:49:36+07:00
- operator: local
- project_root: /mnt/e/Cyber Security/CTF/MetaCTF/gitsleuth
- primary_skill: digital-forensics/SKILL.md
- primary_id: R25
- lead_role: lead
- specialist_roles: []
- hint: GitSleuth CTF
- preset: ctf-public

## auth
- status: granted
- basis: ctf_public
- evidence_of_auth: preset:ctf-public
- MUST NOT proceed if status != granted

## in_scope
- assets:
  - tls://e2ffc08c6b3b8087.live.sbhost.io:1337
- surfaces: []
- activities: []

## out_of_scope
- assets: []
- activities: [dos, phishing_real_users, unrestricted_exfil]

## network_profile
- mode: authorized_target_only
- notes: |
    offline | lab_only | authorized_target_only | unrestricted_lab
    Change mode only after auth.status = granted.
    Presets: offline-sample | ctf-public | own-system

## deliverables
- report: true
- field_journal: true
- diagrams: true
- timeline: true

## constraints
- timebox: {}
- stealth: low
- data_handling: anonymize

## signoff
- ready_for_act: true
- checklist:
  - [x] auth.status = granted
  - [x] in_scope.assets non-empty OR offline sample path set
  - [x] network_profile.mode chosen
  - [ ] out_of_scope reviewed
  - [ ] roles assigned (see skills/ops/role-map.md)

## ops_refs
- skills/ops/scope-contract.md
- skills/ops/evidence-finding-path.md
- skills/ops/role-map.md
- skills/ops/timeline-workitem.md
- skills/ops/IDENTITY.md
