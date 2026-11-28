BEGIN {
    FS = OFS = "\t"
    window = 10
    threshold["echo"] = 12
    protocol_names[1] = "ICMP"
    protocol_names[6] = "TCP"
    protocol_names[17] = "UDP"
    protocol_names[58] = "ICMPv6"
}

# Drop packets that have left the window and decrement their corresponding counts.
function expire(now,    src, pair, port_key) {
    while (first < last && timestamps[first] <= now - window) {
        src = sources[first]
        if (--packets[src] == 0) delete packets[src]
        if (syns[first] && --starts[src] == 0) delete starts[src]
        if (echoes[first] && --echo_count[src] == 0) delete echo_count[src]
        port_key = ports[first]
        if (port_key != "" && --port_count[port_key] == 0) {
            pair = pairs[first]
            delete port_count[port_key]
            if (--distinct[pair] == 0) delete distinct[pair]
        }
        delete timestamps[first]
        delete sources[first]
        delete syns[first]
        delete echoes[first]
        delete ports[first]
        delete pairs[first]
        first++
    }
}

function alert(rule, key, observed, ts, src,    prior) {
    if (observed < threshold[rule]) return
    prior = rule SUBSEP key
    if (prior in last_alert && ts - last_alert[prior] < window) return
    last_alert[prior] = ts
    printf "alert\t%.6f\t%s\t%s\t%d\t%d\n", ts, rule, src, observed, threshold[rule]
}

function packet(ts, src, dst, proto, port, bytes, syn, echo,    pair, key, bucket) {
    if (ts < current_time) ts = current_time
    current_time = ts
    expire(ts)
    timestamps[last] = ts
    sources[last] = src
    syns[last] = syn
    echoes[last] = echo
    ports[last] = ""
    packets[src]++
    if (echo) alert("echo", src, ++echo_count[src], ts, src)
    if (syn) {
        starts[src]++
        pair = src SUBSEP dst
        key = pair SUBSEP port
        if (++port_count[key] == 1) distinct[pair]++
        ports[last] = key
        pairs[last] = pair
        alert("ports", pair, distinct[pair], ts, src)
        alert("syn", src, starts[src], ts, src)
    }
    last++
    alert("spike", src, packets[src], ts, src)

    bucket = int(ts) SUBSEP proto SUBSEP src
    batch_packets[bucket]++
    batch_bytes[bucket] += bytes
    printf "packet\t%.6f\t%s\t%s\t%s\t%s\t%d\n", ts, src, dst, proto, port, bytes
}

function is_ipv4(address,    octet, i) {
    if (split(address, octet, /[.]/) != 4) return 0
    for (i = 1; i <= 4; i++)
        if (octet[i] !~ /^[0-9]+$/ || length(octet[i]) > 3 || octet[i] + 0 > 255) return 0
    return 1
}

function is_address(address, family,    tail) {
    if (family == "IP") return is_ipv4(address)
    if (length(address) > 45 || address !~ /^[0-9A-Fa-f:.]+$/ || address !~ /:/) return 0
    if (address !~ /\./) return 1
    tail = address
    sub(/^.*:/, "", tail)
    return is_ipv4(tail)
}

function capture(line,    fields, header, body, part, src, dst, src_ip, dst_ip, port, proto, flags, syn, number, echo) {
    # Verbose tcpdump prints the IPv4 header and endpoints on separate lines.
    # IPv6 generally carries both on the same line.
    if (line ~ /^[0-9]+\.[0-9]+ IP6? /) {
        capture_family = ""
        split(line, fields, / +/)
        capture_ts = fields[1] + 0
        if (fields[2] == "IP6") {
            if (!match(line, /payload length: [0-9]+\)/)) return
            capture_bytes = 40 + substr(line, RSTART + 16)
        } else {
            if (!match(line, /, length [0-9]+\)/)) return
            capture_bytes = substr(line, RSTART + 9) + 0
        }
        body = substr(line, RSTART + RLENGTH)
        header = substr(line, 1, RSTART - 1)
        if (capture_bytes < 20 || capture_bytes > 65575) return
        capture_protocol = 0
        if (match(header, /(proto|next-header) [^()]+ \([0-9]+\)/)) {
            number = substr(header, RSTART, RLENGTH)
            sub(/^.*\(/, "", number)
            capture_protocol = number + 0
        }
        capture_family = fields[2]
    } else {
        if (capture_family == "" || line !~ /^[[:space:]]/) return
        body = line
    }
    sub(/^[[:space:]]+/, "", body)
    if (body == "") return
    if (split(body, part, /[[:space:]]+/) < 3 || part[2] != ">" || part[3] !~ /:$/) {
        capture_family = ""
        return
    }

    src = part[1]
    dst = part[3]
    sub(/:$/, "", dst)
    proto = capture_protocol in protocol_names ? protocol_names[capture_protocol] : "Other"
    # IPv6 extension headers can precede the transport details.
    if (capture_family == "IP6" && proto == "Other") {
        if (body ~ /: Flags \[[A-Za-z.]+\]/) proto = "TCP"
        else if (body ~ /: (UDP|domain)(,|[[:space:]])/) proto = "UDP"
        else if (body ~ /: ICMP6[, ]/) proto = "ICMPv6"
    }
    port = "-"
    syn = 0
    if ((proto == "TCP" || proto == "UDP") && src ~ /\.[0-9]+$/ && dst ~ /\.[0-9]+$/) {
        src_ip = src
        dst_ip = dst
        sub(/\.[0-9]+$/, "", src_ip)
        sub(/\.[0-9]+$/, "", dst_ip)
        if (is_address(src_ip, capture_family) && is_address(dst_ip, capture_family)) {
            port = dst
            sub(/^.*\./, "", port)
            if (length(port) > 5 || port + 0 > 65535) port = "-"
            src = src_ip
            dst = dst_ip
            if (proto == "TCP" && port != "-" && part[4] == "Flags" && match(part[5], /^\[[A-Za-z.]+\]/)) {
                flags = substr(part[5], RSTART, RLENGTH)
                syn = flags ~ /S/ && flags !~ /\./
            }
        }
    }
    if (proto == "ICMP" || proto == "ICMPv6") {
        sub(/^[^[:space:]]+ +> +[^[:space:]]+: +/, "", body)
        echo = body ~ /^(\[[^]]+\] +)?ICMP6?,? echo request([, ]|$)/
    }
    if (is_address(src, capture_family) && is_address(dst, capture_family))
        packet(capture_ts, src, dst, proto, port, capture_bytes, syn, echo)
    capture_family = ""
}

$1 == "config" {
    threshold["ports"] = $2
    threshold["syn"] = $3
    threshold["spike"] = $4
}

$1 == "tick" {
    now = $2 + 0
    expire(now)
    for (key in last_alert) if (last_alert[key] <= now - window) delete last_alert[key]
    if ($3 == "demo") {
        for (i = 0; i < 1 + tick % 3; i++) {
            proto = ((tick + i) % 3 == 0 ? "TCP" : (tick + i) % 3 == 1 ? "UDP" : "ICMP")
            # Keep normal sample traffic below even the minimum per-source threshold.
            packet(now, "192.0.2." (40 + tick % 10 * 3 + i), "192.0.2.20",
                   proto, "-", 80 + (tick * 59 + i * 71) % 900, 0)
        }
        tick++
    }
}

$1 == "scenario" && $2 == "echo" {
    for (i = 0; i < threshold["echo"]; i++)
        packet($3 + 0, "192.0.2.34", "192.0.2.20", "ICMP", "-", 64, 0, 1)
}

$1 == "scenario" && $2 != "echo" && ($2 in threshold) {
    rule = $2
    src = rule == "ports" ? "192.0.2.31" : rule == "syn" ? "192.0.2.32" : "192.0.2.33"
    for (i = 0; i < threshold[rule]; i++) {
        packet($3 + 0, src, "192.0.2.20", rule == "spike" ? "UDP" : "TCP",
               rule == "ports" ? 9000 + i : 8765, 64, rule != "spike")
    }
}

$1 == "capture" {
    line = $0
    sub(/^[^\t]*\t/, "", line)
    capture(line)
}

$1 == "capture-reset" { capture_family = "" }

$1 == "flush" {
    for (key in batch_packets) {
        split(key, parts, SUBSEP)
        printf "traffic\t%d\t%s\t%s\t%d\t%d\n", parts[1], parts[2], parts[3], batch_packets[key], batch_bytes[key]
        delete batch_packets[key]
        delete batch_bytes[key]
    }
    print "done"
    fflush()
}
