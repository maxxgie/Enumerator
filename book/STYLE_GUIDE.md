# Enumerator Pentester's Handbook - Style Guide

## Writing Principles

1. **Command-first**: Every concept demonstrated with real CLI commands
2. **Output-aware**: Show expected output, not just commands
3. **Workflow-oriented**: Commands grouped into logical workflows
4. **Pentester voice**: "Here's how you find X" not "The system provides X"
5. **No fluff**: Skip theory, focus on execution

## Formatting Standards

### Commands
```bash
# Always use bash code blocks
# Include comments explaining purpose
enumerator intel passive-dns --program 1 --root examplecorp.com \
  --source securitytrails --source censys
```

### Expected Output
```
[green]Passive DNS collected for examplecorp.com[/green]
  Total subdomains: 247
  Sources queried: 2
    securitytrails      89 subdomains
    censys              156 subdomains
```

### Inline Commands
Use `enumerator command --flag` for inline references.

### Placeholders
- `examplecorp.com` - target domain
- `PROGRAM_ID` - numeric program ID (e.g., `1`)
- `SCAN_ID` - numeric scan ID
- `FINDING_ID` - numeric finding ID
- `ASSET_ID` - numeric asset ID

### Callout Boxes

> **⚡ Pro Tip**: Use `SCANNER_CONFIG` and `SCANNER_DB` env vars to avoid repeating flags.

> **⚠️ Gotcha**: Passive DNS requires API keys. Without them, only crt.sh results return.

> **🔗 Handoff**: This workflow produces `subdomains.txt` used in Chapter 3 active recon.

## Chapter Structure

```
# Chapter N: Title

## Phase Overview
- **When**: Engagement phase (e.g., "Day 1-2 of assessment")
- **Prerequisites**: What must be done first
- **Time**: Typical duration (e.g., "2-4 hours")
- **Deliverables**: What you hand to next phase

## Configuration Prerequisites
- Required config sections
- Auth profiles needed
- Scope rules

## Quick Reference Table
| Task | Command | Key Flags |
|------|---------|-----------|

## Workflow 1: [Descriptive Name]
**Goal**: What this achieves
**When**: When to run it

```bash
# Step 1: Command with explanation
command --flag value

# Step 2: Next command
command --flag value
```

**Expected Output**: What you should see
**Artifacts**: Files/db records created
**Next Steps**: What to do with results

## Workflow 2: [Name]
...

## Pro Tips & Gotchas
- **Performance**: Tuning flags
- **False Positives**: Reduction techniques
- **Common Errors**: And fixes

## Integration with Next Phase
- Output artifacts
- Database state
- Config for next chapter
```

## Cross-References

- **Forward**: "See Chapter 5 for scanning these endpoints"
- **Backward**: "Subdomains from Chapter 2 feed this scan"
- **Appendix**: "Full flag list in Appendix A"

## Terminology

| Term | Definition |
|------|------------|
| Program | Engagement container in database |
| Asset | Discovered entity (domain, IP, URL, etc.) |
| Finding | Validated vulnerability with workflow state |
| Candidate | Unvalidated potential vulnerability |
| Intelligence | Passive/active collected data |
| Scope | Allow/deny rules for targeting |
| Auth Profile | Authentication config for logged-in scanning |

## Output Conventions

- **Rich console output** shown as-is (colors, formatting)
- **JSON output** shown pretty-printed
- **File output** referenced by path
- **Database state** described, not raw SQL

## Version Notes

- Book covers Enumerator schema v35+
- CLI commands as of main branch
- Mark version-specific features: `<!-- v35+ -->`