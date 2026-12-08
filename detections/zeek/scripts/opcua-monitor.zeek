##! ot-cybersec — OPC UA (binary) monitoring (Layer 4)
##!
##! Defensive detection for OPC UA, the modern IT/OT convergence protocol.
##!
##! DEPENDENCY: install the ICSNPP OPC UA binary package:
##!     zkg install icsnpp-opcua-binary
##! It provides opcua_binary_* events and logs. Field/event names follow that
##! package; verify against your installed version.
##!
##! Focus:
##!   - Security posture: alert on sessions negotiated with SecurityMode=None
##!     (no signing/encryption) — a common misconfig and an easy MITM foothold.
##!   - Write/method abuse: Write and Call (method invocation) to nodes from
##!     sources not permitted to actuate.
##!   - Peer baselining: new client->server pairs on a conduit.

@load base/frameworks/notice
# @load icsnpp-opcua-binary   # uncomment once installed

module OT_OPCUA;

export {
    redef enum Notice::Type += {
        OPCUA_Unexpected_Peer,    ## session on a non-allowlisted pair
        OPCUA_Insecure_Session,   ## SecurityMode=None (unsigned/unencrypted)
        OPCUA_Write_Or_Call,      ## Write service or method Call from a client
        OPCUA_Unauthorized_Write, ## the above from a non-allowlisted actuator
    };

    const learning = F &redef;

    const allowed_peers: set[string] = {
        # "10.40.1.12/10.40.1.80",   # SCADA client -> OPC UA server
    } &redef;

    ## Clients permitted to Write / Call methods (actuate). Usually few.
    const actuator_clients: set[addr] = {
        # 10.40.1.12,
    } &redef;

    ## OPC UA SecurityMode enum: 1=None, 2=Sign, 3=SignAndEncrypt.
    const insecure_security_mode = 1 &redef;
}

function pair(c: connection): string {
    return fmt("%s/%s", c$id$orig_h, c$id$resp_h);
}

## Call on session creation. Wire to your package's create-session/activate event.
function on_session(c: connection, security_mode: count)
    {
    local p = pair(c);
    if ( learning ) { print fmt("LEARN opcua pair=%s secmode=%d", p, security_mode); return; }

    if ( p !in allowed_peers )
        NOTICE([$note=OPCUA_Unexpected_Peer, $conn=c,
                $msg=fmt("OPC UA session on non-allowlisted pair %s", p),
                $identifier=p]);

    if ( security_mode == insecure_security_mode )
        NOTICE([$note=OPCUA_Insecure_Session, $conn=c,
                $msg=fmt("OPC UA SecurityMode=None (unsigned/unencrypted) %s", p),
                $identifier=fmt("insec/%s", p)]);
    }

## Call on a Write service request or a method Call request.
function on_write_or_call(c: connection, service: string)
    {
    local p = pair(c);
    if ( learning ) { print fmt("LEARN opcua %s pair=%s", service, p); return; }

    NOTICE([$note=OPCUA_Write_Or_Call, $conn=c,
            $msg=fmt("OPC UA %s from %s to %s", service, c$id$orig_h, c$id$resp_h),
            $identifier=fmt("wc/%s/%s", service, p)]);

    if ( c$id$orig_h !in actuator_clients )
        NOTICE([$note=OPCUA_Unauthorized_Write, $conn=c,
                $msg=fmt("OPC UA %s from NON-actuator client %s", service, c$id$orig_h),
                $identifier=fmt("wc-src/%s", c$id$orig_h)]);
    }

## EXAMPLE bindings — replace with your icsnpp-opcua-binary events:
## event opcua_binary_activate_session(...) { on_session(c, security_mode); }
## event opcua_binary_write(...)            { on_write_or_call(c, "Write"); }
## event opcua_binary_call(...)             { on_write_or_call(c, "Call");  }
