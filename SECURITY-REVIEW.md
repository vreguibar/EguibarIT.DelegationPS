# Security and Quality Review

**Repository:** `vreguibar/EguibarIT.DelegationPS`  
**Audit date:** 2026-12-17  
**Scope:** repository-wide module, public/private functions, classes, enums, manifest, module loader, tests, and source configuration

## Executive Summary

The repository-wide security review identified two actionable findings. Both require source changes:

1. stale-SID removal does not reliably increment or commit removals;
2. a service-name CIM filter can be manipulated by WQL metacharacters.

The module manifest validates successfully. The Pester suite is not fully green: 81 tests passed and 17 failed. PSScriptAnalyzer reported 1 error, 475 warnings, and 707 information findings across the source directories.

## Security Findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | [Public/Miscellaneous/Remove-UnknownSID.ps1](Public/Miscellaneous/Remove-UnknownSID.ps1) | 194-204 | Stale-SID removal never initializes or increments `unknownSidsFound`, so strict-mode and commit behavior can prevent the ACL commit. | 10/10 |
| 2 | 🟡 MEDIUM | [Public/Services/Set-ServicePermission.ps1](Public/Services/Set-ServicePermission.ps1) | 225 | `ServiceName` is interpolated directly into a WQL filter without escaping WQL string metacharacters. | 8/10 |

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
