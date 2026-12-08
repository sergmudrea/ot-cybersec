##! ot-cybersec — Modbus/TCP specification-based baselining (Layer 4)
##!
##! Defensive detection. Uses Zeek's core Modbus analyzer (no plugin needed).
##! Idea: in OT the (master -> slave, function) set is tiny and fixed. Define the
##! allowlist of what is normal; alert on everything else. This beats mutation
##! (CC-4) because it filters on *allowed peer+function*, not on payload bytes.
##!
##! HOW TO USE
##!   1. Run Zeek on a clean capture to learn your normal peers/functions
##!      (set learning=T below), review modbus_baseline.log, then freeze the
##!      allowlist in the redef tables and set learning=F for production.
##!   2. Load at a Layer-1 conduit sensor. Alerts go to Zeek's Notice framework.
##!
##! TUNE THIS TO YOUR PLANT. The shipped tables are examples, not truth.

@load base/protocols/modbus
@load base/frameworks/notice

module OT_Modbus;

export {
    redef enum Notice::Type += {
        ## A Modbus conversation on a peer pair not in the allowlist.
        Unexpected_Peer,
        ## A function code not allowed for this master->slave pair.
        Unexpected_Function,
        ## A write / programming function from a source not allowed to write.
        Unauthorized_Write,
    };

    ## Set T on a clean capture to emit the learned baseline to modbus_baseline.log,
    ## then copy entries into the redef tables below and set F.
    const learning = F &redef;

    ## Allowed master->slave peer pairs: "orig_ip/resp_ip".
    const allowed_peers: set[string] = {
        # "10.20.1.10/10.20.1.50",   # HMI-1 -> PLC-1
    } &redef;

    ## Allowed function codes per peer pair. Key "orig_ip/resp_ip".
    ## Modbus codes: 1 RdCoil 2 RdDiscrete 3 RdHolding 4 RdInput
    ##               5 WrCoil 6 WrReg 15 WrCoils 16 WrRegs 43 EncapIf
    const allowed_functions: table[string] of set[count] = {
        # ["10.20.1.10/10.20.1.50"] = set(3, 4),   # this HMI only reads
    } &redef;

    ## Write/programming function codes — high-signal if from an unexpected source.
    const write_functions: set[count] = { 5, 6, 15, 16, 22, 23, 43 } &redef;
}

function pair(c: connection): string {
    return fmt("%s/%s", c$id$orig_h, c$id$resp_h);
}

event modbus_message(c: connection, headers: ModbusHeaders, is_orig: bool)
    {
    if ( ! is_orig ) return;          # evaluate requests (master -> slave)
    local p = pair(c);
    local fc = headers$function_code;

    if ( learning )
        {
        print fmt("LEARN pair=%s function=%d", p, fc);
        return;
        }

    if ( p !in allowed_peers )
        {
        NOTICE([$note=Unexpected_Peer, $conn=c,
                $msg=fmt("Modbus from non-allowlisted peer pair %s (fc=%d)", p, fc),
                $identifier=p]);
        return;                        # one notice per unexpected pair is enough
        }

    if ( p in allowed_functions && fc !in allowed_functions[p] )
        NOTICE([$note=Unexpected_Function, $conn=c,
                $msg=fmt("Modbus fc=%d not in allowlist for pair %s", fc, p),
                $identifier=fmt("%s/%d", p, fc)]);

    if ( fc in write_functions &&
         ( p !in allowed_functions || fc !in allowed_functions[p] ) )
        NOTICE([$note=Unauthorized_Write, $conn=c,
                $msg=fmt("Modbus WRITE/program fc=%d from %s to %s",
                         fc, c$id$orig_h, c$id$resp_h),
                $identifier=fmt("wr/%s/%d", p, fc)]);
    }
