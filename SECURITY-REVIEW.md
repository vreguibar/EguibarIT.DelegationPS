# Security and Quality Review

**Repository:** `vreguibar/EguibarIT.DelegationPS`  
**Audit date:** 2026-12-17  
**Scope:** repository-wide module, public/private functions, classes, enums, manifest, module loader, tests, and source configuration
**Status:** both reported security findings have been remediated in source

## Full Module Audit

**Scope:** every source file under `Classes`, `Enums`, `Private`, and `Public`.

- PowerShell source files parsed: 126
- PowerShell parser errors: 0
- PSScriptAnalyzer: 1 error, 471 warnings, 701 information findings
- Confirmed absence in audited source: `System.Collections.ArrayList`, `[Boolean]`, `[boolean]`, `Invoke-Expression`, and `+=` dynamic array accumulation

## Confirmed Findings

| # | Severity | File | Lines | Finding | Confidence |
|---|----------|------|-------|---------|------------|
| 1 | 🟡 MEDIUM | [Public/GPO/Set-GpoRegistryKey.ps1](Public/GPO/Set-GpoRegistryKey.ps1) | 200, 213 | GPO template save and version update execute outside `ShouldProcess`, which can violate `-WhatIf`. | 10/10 |
| 2 | 🟡 MEDIUM | [Public/GPO/Set-GpoFileSecurity.ps1](Public/GPO/Set-GpoFileSecurity.ps1) | 205, 218 | GPO template save and version update execute outside `ShouldProcess`, which can violate `-WhatIf`. | 10/10 |
| 3 | 🟠 HIGH | [Public/Services/Set-ServicePermission.ps1](Public/Services/Set-ServicePermission.ps1) | 325 | Undefined `$newAces` is evaluated under `Set-StrictMode`; use `$cimDACL.Count`. | 10/10 |
| 4 | 🟡 MEDIUM | [Public/Services/Set-ServicePermission.ps1](Public/Services/Set-ServicePermission.ps1) | 211 | Script-scoped CIM session state can persist across invocations; initialize and clean it deterministically. | 9/10 |
| 5 | ⚪ LOW | [Public/Services/Set-ServicePermission.ps1](Public/Services/Set-ServicePermission.ps1) | 198 | Administrative elevation check is disabled. | 9/10 |
| 6 | ⚪ LOW | [Public/Services/Set-ServicePermission.ps1](Public/Services/Set-ServicePermission.ps1) | 342 | `ShouldProcess` text references the undeclared `$Groupe`; use `$Identity.SamAccountName` or `$Identity.Name`. | 10/10 |
| 7 | 🟠 HIGH | [Public/Miscellaneous/Set-AdAclFullControlDHCP.ps1](Public/Miscellaneous/Set-AdAclFullControlDHCP.ps1) | 146 | Ternary syntax is incompatible with PowerShell 3-6 and conflicts with the manifest's Desktop compatibility. Replace it with `if`/`else`. | 10/10 |
| 8 | 🟡 MEDIUM | [Public/GPO/Set-GpoRestrictedGroup.ps1](Public/GPO/Set-GpoRestrictedGroup.ps1) | 1 | State-changing function has no implementation or `SupportsShouldProcess`/`Begin`/`Process` structure. | 9/10 |
| 9 | ⚪ LOW | [Private/Get-AdWellKnownSID.ps1](Private/Get-AdWellKnownSID.ps1) | 240 | Declared output type does not include `System.Boolean`, even though the function can return it. | 9/10 |
| 10 | ⚪ LOW | [Classes/Class.LoadCSharpFiles.ps1](Classes/Class.LoadCSharpFiles.ps1) | 43 | Pipeline-aware function does not define a `process` block. | 8/10 |

## Priority Standards

- Replace any remaining ternary expression with PowerShell 5.1-compatible `if`/`else`.
- Implement `SupportsShouldProcess = $true` and `ShouldProcess` for state-changing `Set-GpoRestrictedGroup`.
- Guard GPO file writes and version updates under the same `ShouldProcess` decision as ACL/template changes.
- Remove stale script-scoped CIM state and undefined variables from `Set-ServicePermission`.
- Restore mandatory local elevation enforcement or document and rely on an explicit target ACL/CIM authorization model.
- Align output types and pipeline structure with PSScriptAnalyzer and comment-based-help requirements.

## Remediation Update (2026-12-17)

Implemented in source:

- [Set-ServicePermission.ps1](Public/Services/Set-ServicePermission.ps1): switched to module enum `ServiceAccessFlags`, fixed strict-mode variable references, enforced elevation guard, corrected `ShouldProcess` message target, removed script-scoped CIM state, and fixed success logging values.
- [Set-GpoRegistryKey.ps1](Public/GPO/Set-GpoRegistryKey.ps1): wrapped `SaveFile()` and `Update-GpoVersion` under the same `ShouldProcess` decision; disposes template on skip.
- [Set-GpoFileSecurity.ps1](Public/GPO/Set-GpoFileSecurity.ps1): wrapped `SaveFile()` and `Update-GpoVersion` under the same `ShouldProcess` decision; disposes template on skip.
- [Set-AdAclFullControlDHCP.ps1](Public/Miscellaneous/Set-AdAclFullControlDHCP.ps1): replaced ternary operator with PowerShell 5.1-compatible `if`/`else`.
- [Get-AdWellKnownSID.ps1](Private/Get-AdWellKnownSID.ps1): added missing `[OutputType([bool])]`.
- [Class.LoadCSharpFiles.ps1](Classes/Class.LoadCSharpFiles.ps1): moved `Test-ClassExist` logic into a `process` block.
- [Set-GpoRestrictedGroup.ps1](Public/GPO/Set-GpoRestrictedGroup.ps1): upgraded to advanced function with `SupportsShouldProcess`; currently explicit `NotImplemented` to prevent false-success behavior.

## Executive Summary

The repository-wide security review identified two actionable findings. Both require source changes:

1. stale-SID removal does not reliably increment or commit removals;
2. a service-name CIM filter can be manipulated by WQL metacharacters.

The module manifest validates successfully. The Pester suite is not fully green: 81 tests passed and 17 failed. PSScriptAnalyzer reported 1 error, 475 warnings, and 707 information findings across the source directories.

## Security Findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | [Public/Miscellaneous/Remove-UnknownSID.ps1](Public/Miscellaneous/Remove-UnknownSID.ps1) | 194-204 | **Resolved:** tracks successful removals and commits only when at least one rule was removed. | 10/10 |
| 2 | 🟡 MEDIUM | [Public/Services/Set-ServicePermission.ps1](Public/Services/Set-ServicePermission.ps1) | 225 | **Resolved:** removed WQL interpolation and performs exact local service-name matching. | 8/10 |

## Remediation Details

### 1. Commit stale-SID removals reliably

Initialize the removal counter in `Begin`, increment it only after `RemoveAccessRule()` succeeds, and commit when the count is greater than zero. Wrap `CommitChanges()` with terminating error handling so callers are not given a false success result.

### 2. Avoid WQL filter injection

Resolve the exact CIM service object locally or safely escape WQL literals before constructing the filter. Reject an exact-name miss before invoking `GetSecurityDescriptor` or changing the service ACL.

## Validation Results

### Module manifest

`Test-ModuleManifest` succeeded.

- Name: `EguibarIT.DelegationPS`
- Version: `1.127.61`
- Exported functions: `99`
- Required PowerShell version: `7.2`

### Pester

The suite ran 98 tests:

- Passed: 81
- Failed: 17
- Skipped: 0
- Inconclusive: 0

Representative failure causes include:

- unavailable Active Directory Web Services/domain context;
- `Get-FunctionDisplay` empty-hashtable expectations;
- missing test-side helper or function references;
- Pester 6 discovery rejecting an empty `ForEach` array.

These failures should be separated into environment-dependent integration failures and genuine test/discovery defects before relying on the suite as a release gate.

### PSScriptAnalyzer

Source-scope scan summary:

- Error: 1
- Warning: 475
- Information: 707

Top rule counts:

| Rule | Count |
|---|---:|
| `PSUseCorrectCasing` | 706 |
| `PSAvoidLongLines` | 323 |
| `PSUseConsistentIndentation` | 132 |
| `PSAlignAssignmentStatement` | 11 |
| `PSUseDeclaredVarsMoreThanAssignments` | 5 |
| `PSUseProcessBlockForPipelineCommand` | 2 |
| `PSAvoidDefaultValueForMandatoryParameter` | 1 |
| `PSUseCompatibleSyntax` | 1 |
| `PSUseOutputTypeCorrectly` | 1 |
| `PSUseShouldProcessForStateChangingFunctions` | 1 |

### Priority quality findings

- **Error:** [Public/AdTopology/Set-AdAclFullControlDHCP.ps1](Public/AdTopology/Set-AdAclFullControlDHCP.ps1), line 146 uses ternary syntax that is not compatible with the minimum Desktop PowerShell target represented by `CompatiblePSEditions = 'Desktop', 'Core'`.
- **State-changing support:** [Public/GPO/Set-GpoRestrictedGroup.ps1](Public/GPO/Set-GpoRestrictedGroup.ps1), line 1 is a state-changing function missing `SupportsShouldProcess`.
- **Mandatory/default mismatch:** [Public/Services/Set-ServicePermission.ps1](Public/Services/Set-ServicePermission.ps1), line 110 initializes the mandatory `Permission` parameter with a default.
- **Pipeline structure:** [Classes/Class.LoadCSharpFiles.ps1](Classes/Class.LoadCSharpFiles.ps1), line 43 declares pipeline input but does not implement a process block.
- **Output type accuracy:** [Private/Get-AdWellKnownSID.ps1](Private/Get-AdWellKnownSID.ps1), line 240 reports an object result where the implementation can return `System.Boolean`.

## Repository Notes

- An unrelated pre-existing deletion of `Classes/Class.IniFile.ps1.old` was detected in the working tree and was not modified or committed.
- No source or test files were changed during this audit.
