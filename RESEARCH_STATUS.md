# UPF measurement and reporting experiments

The original single-VM demo pinned UPF 616a4ff6cbd2e7de2bccd39399f37425f373bcc8.
Keep its measurements separate from the N4 path HA experiments. For gtp5g v0.9.5,
periodic-only rules use seconds in the kernel. Volume threshold and quota rules
use a single kernel counter bucket and keep the userspace reporting timer.
No out-of-tree counter patch is required for this experiment.

The optional `pfcp.usageReportWindow` gates new usage reports on the
PFCP server's total number of outstanding requests.
Zero disables this limit. The N4 Helm lab uses 8. Queued reports are held in
memory and may be delayed or lost on restart. Check delivery and charging
independently before enabling this option outside the lab.

## Historical test results for the original seconds conversion

Publication check: the full `go test -race -p 1 ./internal/forwarder` did not pass. Kernel link creation returned `operation not permitted`; the failure path also reported a data race in `OpenGtp5g` and a nil-pointer panic. This branch is not validated for deployment.

The isolated `TestURRKernelMeasurementPeriodUsesSeconds` race-enabled regression test passes; this does not replace the failed full-package check.
