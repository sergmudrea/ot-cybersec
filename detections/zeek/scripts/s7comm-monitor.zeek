##! ot-cybersec — S7comm / S7comm-Plus monitoring (Layer 4)
##!
##! Defensive detection for Siemens S7 (S7-300/400/1200/1500) control traffic.
##!
##! DEPENDENCY: core Zeek has no S7 analyzer. Install the ICSNPP S7comm package:
##!     zkg install icsnpp-s7comm
##! It provides the s7comm_* / s7comm_plus_* events and logs used below. Event
##! and field names follow that package; verify against your installed version.
##!
##! Focus: the *dangerous* S7 jobs — stop/start CPU, program (block) download/
##! upload, and engineering functions — plus peer baselining. A logic download
##! or a CPU STOP from anything other than the sanctioned engineering station is
##! among the highest-signal events in an ICS (TRITON/Stuxnet class).

@load base/frameworks/notice
# @load icsnpp-s7comm   # uncomment once the package is installed

module OT_S7;

export {
    redef enum Notice::Type += {
        S7_Unexpected_Peer,       ## S7 session on a non-allowlisted peer pair
        S7_CPU_Control,           ## CPU STOP / WARM/COLD start requested
        S7_Program_Transfer,      ## Block (program) download/upload
        S7_Unauthorized_Source,   ## privileged job from a non-EWS source
    };

    const learning = F &redef;

    ## Allowed peer pairs "orig_ip/resp_ip" (EWS/HMI -> PLC).
    const allowed_peers: set[string] = {
        # "10.30.1.5/10.30.1.40",   # EWS -> PLC-S7-1
    } &redef;

    ## Sources permitted to issue privileged jobs (program download, CPU control).
    ## Normally ONLY the engineering workstation(s).
    const engineering_sources: set[addr] = {
        # 10.30.1.5,
    } &redef;

    ## S7comm job function codes treated as CPU control (PLC run/stop).
    ## Verify codes against your S7 variant / package; these are the common ones.
    const cpu_control_funcs: set[count] = { 0x28, 0x29 } &redef;  # PI-service stop/start
    ## Program (block) transfer sub-functions: download/upload.
    const program_funcs: set[count]     = { 0x1A, 0x1B, 0x1D, 0x1E, 0x1F } &redef;
}

function pair(c: connection): string {
    return fmt("%s/%s", c$id$orig_h, c$id$resp_h);
}

## Generic hook: adapt the signature to your installed icsnpp-s7comm events.
## Many deployments get the function code from the s7comm job header event.
## Below is the shape; wire it to the exact event your package exposes.
function evaluate(c: connection, func: count)
    {
    local p = pair(c);

    if ( learning ) { print fmt("LEARN s7 pair=%s func=0x%x", p, func); return; }

    if ( p !in allowed_peers )
        NOTICE([$note=S7_Unexpected_Peer, $conn=c,
                $msg=fmt("S7 session on non-allowlisted pair %s (func=0x%x)", p, func),
                $identifier=p]);

    if ( func in cpu_control_funcs )
        {
        NOTICE([$note=S7_CPU_Control, $conn=c,
                $msg=fmt("S7 CPU control func=0x%x from %s", func, c$id$orig_h),
                $identifier=fmt("cpu/%s", p)]);
        if ( c$id$orig_h !in engineering_sources )
            NOTICE([$note=S7_Unauthorized_Source, $conn=c,
                    $msg=fmt("S7 CPU control from NON-engineering source %s", c$id$orig_h),
                    $identifier=fmt("cpu-src/%s", c$id$orig_h)]);
        }

    if ( func in program_funcs )
        {
        NOTICE([$note=S7_Program_Transfer, $conn=c,
                $msg=fmt("S7 program block transfer func=0x%x %s->%s",
                         func, c$id$orig_h, c$id$resp_h),
                $identifier=fmt("prog/%s", p)]);
        if ( c$id$orig_h !in engineering_sources )
            NOTICE([$note=S7_Unauthorized_Source, $conn=c,
                    $msg=fmt("S7 program transfer from NON-engineering source %s", c$id$orig_h),
                    $identifier=fmt("prog-src/%s", c$id$orig_h)]);
        }
    }

## EXAMPLE binding — replace event name/args with your icsnpp-s7comm version.
## event s7comm_job_header(c: connection, rosctr: count, func: count, ...)
##     { evaluate(c, func); }
