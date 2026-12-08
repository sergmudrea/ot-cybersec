##! ot-cybersec — C2 beacon scoring from conn.log (Layer 4, CC-1)
##!
##! Defensive detection. Catches periodic C2 check-ins WITHOUT decrypting payload,
##! by scoring the *rhythm* of outbound connections per (src -> dst, dport).
##! Works against fronted WSS/443 and dead-drop polling alike, because beacons are
##! regular even when encrypted and even with jitter.
##!
##! Method: collect connection start times per key over a window; if there are
##! enough connections and their inter-arrival intervals have low relative
##! dispersion (small stddev/mean), score it a likely beacon. Restrict to OT->
##! external destinations so internal chatter doesn't drown it.
##!
##! TUNE: window, min_conns, and the dispersion threshold to your environment.

@load base/protocols/conn
@load base/frameworks/notice

module OT_Beacon;

export {
    redef enum Notice::Type += { Likely_Beacon };

    ## Periodic evaluation event (declared so it can be scheduled).
    global sweep: event();

    ## Scoring window.
    const window         = 1hr   &redef;
    ## Minimum connections in the window before scoring.
    const min_conns      = 8     &redef;
    ## Max coefficient of variation (stddev/mean of intervals) to call it periodic.
    ## 0.0 = perfectly regular; ~0.25 tolerates typical jitter.
    const max_cv         = 0.25  &redef;
    ## Only score flows leaving these OT nets. Set to your OT/IDMZ ranges.
    const ot_nets: set[subnet] = {
        # 10.20.0.0/16, 10.30.0.0/16,
    } &redef;
}

type Key: record {
    orig: addr;
    resp: addr;
    dport: port;
};

global seen: table[Key] of vector of double &create_expire=2*window;

function is_external(a: addr): bool {
    return ! ( a in 10.0.0.0/8 || a in 172.16.0.0/12 || a in 192.168.0.0/16 );
}

event connection_established(c: connection)
    {
    local o = c$id$orig_h;
    local r = c$id$resp_h;

    # OT source, external destination only.
    if ( |ot_nets| > 0 && o !in ot_nets ) return;
    if ( ! is_external(r) ) return;

    local k: Key = [$orig=o, $resp=r, $dport=c$id$resp_p];
    if ( k !in seen ) seen[k] = vector();
    seen[k] += network_time();
    }

## Periodically evaluate accumulated start-times for periodicity.
event zeek_init()
    {
    schedule window { OT_Beacon::sweep() };
    }

event OT_Beacon::sweep()
    {
    for ( k in seen )
        {
        local ts = seen[k];
        if ( |ts| < min_conns ) next;

        # inter-arrival intervals
        local n = |ts|;
        local sum = 0.0; local cnt = 0;
        local i = 1;
        local intervals: vector of double = vector();
        while ( i < n )
            {
            local d = ts[i] - ts[i-1];
            if ( d > 0.0 ) { intervals += d; sum += d; ++cnt; }
            ++i;
            }
        if ( cnt < min_conns - 1 ) next;

        local mean = sum / cnt;
        if ( mean <= 0.0 ) next;

        # standard deviation
        local var_sum = 0.0; local j = 0;
        while ( j < |intervals| )
            { local dv = intervals[j] - mean; var_sum += dv*dv; ++j; }
        local sd = sqrt(var_sum / cnt);
        local cv = sd / mean;

        if ( cv <= max_cv )
            NOTICE([$note=Likely_Beacon,
                    $src=k$orig, $dst=k$resp,
                    $msg=fmt("Likely C2 beacon %s -> %s:%s | n=%d interval~%.0fs cv=%.2f",
                             k$orig, k$resp, k$dport, |ts|, mean, cv),
                    $identifier=fmt("beacon/%s/%s/%s", k$orig, k$resp, k$dport)]);
        }

    seen = table();
    schedule window { OT_Beacon::sweep() };
    }
