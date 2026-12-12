# Undeployed research candidate

This branch fixes the gtp5g netlink MeasurementPeriod unit (seconds instead of nanoseconds)
and adds a regression test. It has not been loaded into the validated single-VM school demo.
The main project pins the original UPF source commit 616a4ff6cbd2e7de2bccd39399f37425f373bcc8.
Do not attribute earlier HA or baseline measurements to this candidate. Kernel counter patches
are separate undeployed research artifacts in the main project's ha/contributions directory.

Publication check: the full `go test -race -p 1 ./internal/forwarder` did not pass. Kernel link creation returned `operation not permitted`; the failure path also reported a data race in `OpenGtp5g` and a nil-pointer panic. This branch is not validated for deployment.

The isolated `TestURRKernelMeasurementPeriodUsesSeconds` race-enabled regression test passes; this does not replace the failed full-package check.
