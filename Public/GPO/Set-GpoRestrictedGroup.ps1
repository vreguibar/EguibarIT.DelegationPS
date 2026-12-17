function Set-GpoRestrictedGroup {
    <#
        .SYNOPSIS
            Placeholder for Restricted Groups GPO configuration.

        .DESCRIPTION
            This function is not yet implemented. It currently provides an explicit
            terminating error so callers do not assume successful execution.

        .PARAMETER GpoToModify
            Name of the target Group Policy Object.

        .PARAMETER Force
            Bypass confirmation prompts.
    #>

    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType([void])]
    param(
        [Parameter(Mandatory = $true,
            ValueFromPipeline = $true,
            ValueFromPipelineByPropertyName = $true,
            HelpMessage = 'Name of the GPO to modify.',
            Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]
        $GpoToModify,

        [Parameter(Mandatory = $false,
            ValueFromPipeline = $false,
            ValueFromPipelineByPropertyName = $false,
            HelpMessage = 'Bypass confirmation prompts.',
            Position = 1)]
        [switch]
        $Force
    )

    begin {
        Set-StrictMode -Version Latest
    } #end Begin

    process {
        if ($Force -or $PSCmdlet.ShouldProcess($GpoToModify, 'Configure Restricted Groups policy')) {
            $PSCmdlet.ThrowTerminatingError(
                [System.Management.Automation.ErrorRecord]::new(
                    [System.NotImplementedException]::new('Set-GpoRestrictedGroup is not implemented.'),
                    'SetGpoRestrictedGroup.NotImplemented',
                    [System.Management.Automation.ErrorCategory]::NotImplemented,
                    $GpoToModify
                )
            )
        } #end If
    } #end Process
} #end Function Set-GpoRestrictedGroup
