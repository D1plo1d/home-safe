//! The map reader against map responses shaped as Tailscale's control
//! server writes them, checked against Tailscale's own Rust types reading
//! the same bytes. Fed in pieces of every size.

use hs_tailnet::netmap::{Netmap, Reader};
use serde_json::{Value, json};

fn hex(b: u8) -> String {
    format!("{b:02x}").repeat(32)
}

fn node(i: u32) -> Value {
    let b = (i as u8).wrapping_mul(3).wrapping_add(1);
    json!({
        "ID": 1000 + i,
        "StableID": format!("n{i}CNTRL"),
        "Name": format!("host-{i}.tail1234.ts.net."),
        "User": 4242,
        "Key": format!("nodekey:{}", hex(b)),
        "KeyExpiry": "2027-06-01T00:00:00Z",
        "Machine": format!("mkey:{}", hex(b.wrapping_add(1))),
        "DiscoKey": format!("discokey:{}", hex(b.wrapping_add(2))),
        "Addresses": [format!("100.64.{}.{}/32", i / 200, i % 200 + 1), format!("fd7a:115c:a1e0::{:x}/128", i + 1)],
        "AllowedIPs": [format!("100.64.{}.{}/32", i / 200, i % 200 + 1), format!("fd7a:115c:a1e0::{:x}/128", i + 1)],
        "Endpoints": [format!("203.0.113.{}:41641", i % 250), format!("[2001:db8::{:x}]:41641", i), format!("192.168.1.{}:41641", i % 250), "10.0.0.9:3000", "10.0.0.10:3001", "10.0.0.11:3002"],
        "DERP": "127.3.3.40:2",
        "HomeDERP": 1 + i % 5,
        "Hostinfo": {
            "IPNVersion": "1.90.1-t1234abcd",
            "OS": if i.is_multiple_of(2) { "iOS" } else { "linux" },
            "OSVersion": "18.2",
            "Hostname": format!("host-{i}"),
            "Services": [{"Proto": "peerapi4", "Port": 62000}, {"Proto": "peerapi6", "Port": 62000}],
            "NetInfo": {"MappingVariesByDestIP": false, "WorkingUDP": true, "PreferredDERP": 1, "DERPLatency": {"1-v4": 0.012, "2-v4": 0.031}},
            "Userspace": false,
            "Sharee": false
        },
        "Created": "2025-01-01T00:00:00Z",
        "Cap": 130,
        "Tags": ["tag:server"],
        "PrimaryRoutes": [],
        "LastSeen": "2026-12-20T12:00:00Z",
        "Online": !i.is_multiple_of(3),
        "MachineAuthorized": true,
        "Capabilities": ["https://tailscale.com/cap/file-sharing"],
        "CapMap": {"https://tailscale.com/cap/file-sharing": null, "https://tailscale.com/cap/ssh": [{"long": "x".repeat(300)}]},
        "ComputedName": format!("host-{i}"),
        "ComputedNameWithHost": format!("host-{i}")
    })
}

fn derp_map() -> Value {
    let mut regions = serde_json::Map::new();
    for r in 1..=28u32 {
        regions.insert(r.to_string(), json!({
            "RegionID": r,
            "RegionCode": format!("r{r}"),
            "RegionName": format!("Region {r}"),
            "Nodes": [
                {"Name": format!("{r}s"), "RegionID": r, "HostName": format!("derp{r}s.tailscale.com"), "STUNOnly": true, "IPv4": "198.51.100.1"},
                {"Name": format!("{r}a"), "RegionID": r, "HostName": format!("derp{r}a.tailscale.com"), "IPv4": format!("198.51.100.{r}"), "IPv6": "2001:db8::1", "CanPort80": true},
                {"Name": format!("{r}b"), "RegionID": r, "HostName": format!("derp{r}b.tailscale.com"), "IPv4": format!("198.51.101.{r}")}
            ]
        }));
    }
    json!({"Regions": regions, "HomeParams": {"RegionScore": {"1": 0.9}}})
}

fn first_response(peers: u32) -> String {
    let user_profiles: Vec<Value> = (0..peers).map(|i| json!({"ID": i, "LoginName": format!("user{i}@example.com"), "DisplayName": format!("User {i}"), "ProfilePicURL": format!("https://example.com/pic/{}", "p".repeat(80))})).collect();
    let filter: Vec<Value> = (0..20).map(|i| json!({"SrcIPs": ["*"], "DstPorts": [{"IP": format!("100.64.0.{i}"), "Ports": {"First": 0, "Last": 65535}}]})).collect();
    let mut me = node(9999);
    me["Addresses"] = json!(["100.101.7.23/32", "fd7a:115c:a1e0::1/128"]);
    me["Name"] = json!("greenhouse-1.tail1234.ts.net.");
    json!({
        "MapSessionHandle": "abc",
        "Seq": 1,
        "Node": me,
        "DERPMap": derp_map(),
        "Peers": (0..peers).map(node).collect::<Vec<_>>(),
        "DNSConfig": {"Resolvers": [{"Addr": "https://dns.example/dns-query"}], "Domains": ["tail1234.ts.net"]},
        "Domain": "example.com",
        "CollectServices": false,
        "PacketFilter": filter,
        "UserProfiles": user_profiles,
        "ControlTime": "2026-12-20T12:00:00Z"
    })
    .to_string()
}

fn framed(json: &str) -> Vec<u8> {
    let mut v = (json.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(json.as_bytes());
    v
}

fn feed<const P: usize, const R: usize>(
    reader: &mut Reader<P, R>,
    map: &mut Netmap<P, R>,
    bytes: &[u8],
    piece: usize,
) -> u32 {
    bytes
        .chunks(piece)
        .map(|c| reader.feed(c, map).expect("reads"))
        .sum()
}

fn ipv4_of(addr: &str) -> [u8; 4] {
    let ip: std::net::Ipv4Addr = addr.split('/').next().unwrap().parse().unwrap();
    ip.octets()
}

#[test]
fn reads_what_tailscale_reads() {
    let text = first_response(40);
    // Tailscale's own types accept the same document.
    let theirs: ts_control_serde::MapResponse =
        serde_json::from_str(&text).expect("valid for Tailscale's types");
    let their_peers = theirs.peers.as_ref().unwrap();
    assert_eq!(their_peers.len(), 40);
    let bytes = framed(&text);
    println!("first map response: {} bytes", bytes.len());

    for piece in [1, 7, 100, 1400, 4077, bytes.len()] {
        let mut reader = Reader::<64, 32>::new();
        let mut map = Netmap::<64, 32>::default();
        assert_eq!(feed(&mut reader, &mut map, &bytes, piece), 1);
        assert_eq!(map.ipv4, Some([100, 101, 7, 23]));
        assert_eq!(
            &map.name[..map.name_len as usize],
            b"greenhouse-1.tail1234.ts.net."
        );
        assert_eq!(map.peer_count, 40);
        for (ours, theirs) in map.peers().iter().zip(their_peers) {
            assert_eq!(ours.id, theirs.id);
            assert_eq!(ours.key, <[u8; 32]>::from(theirs.key));
            assert_eq!(Some(ours.disco), theirs.disco_key.map(<[u8; 32]>::from));
            assert_eq!(ours.ipv4, theirs.addresses.0.addr().octets());
            assert_eq!(Some(ours.home_derp as u32), theirs.home_derp.map(u32::from));
            let v4: Vec<_> = theirs
                .endpoints
                .iter()
                .filter_map(|e| match e {
                    std::net::SocketAddr::V4(a) => Some((a.ip().octets(), a.port())),
                    _ => None,
                })
                .take(4)
                .collect();
            assert_eq!(&ours.endpoints[..ours.endpoint_count as usize], &v4[..]);
            assert_eq!(Some(ours.online), theirs.online);
        }
        assert_eq!(map.region_count, 28);
        let r1 = map.regions().iter().find(|r| r.id == 1).unwrap();
        assert_eq!(
            r1.host(),
            "derp1a.tailscale.com",
            "STUN-only relays are passed over"
        );
        assert_eq!(r1.ipv4, [198, 51, 100, 1]);
        assert_eq!(r1.derp_port, 443);
    }
}

#[test]
fn a_full_table_keeps_the_first_and_counts_the_rest() {
    let bytes = framed(&first_response(40));
    let mut reader = Reader::<32, 8>::new();
    let mut map = Netmap::<32, 8>::default();
    feed(&mut reader, &mut map, &bytes, 512);
    assert_eq!(map.peer_count, 32);
    assert_eq!(map.peers_dropped, 8);
    assert_eq!(map.region_count, 8);
}

#[test]
fn applies_changes_removals_patches_and_keep_alives() {
    let mut reader = Reader::<64, 32>::new();
    let mut map = Netmap::<64, 32>::default();
    let mut stream = framed(&first_response(10));
    let mut changed = node(3);
    changed["Endpoints"] = json!(["198.51.100.77:5555"]);
    stream.extend(framed(
        &json!({"PeersChanged": [changed, node(50)], "PeersRemoved": [1004, 1005]}).to_string(),
    ));
    stream.extend(framed(&json!({"PeersChangedPatch": [{"NodeID": 1006, "DERPRegion": 9, "Endpoints": ["192.0.2.1:1"], "Online": false}]}).to_string()));
    let keep_alive = framed(&json!({"KeepAlive": true}).to_string());
    // A later full list replaces the table.
    let full = framed(&json!({"Peers": [node(1), node(2)]}).to_string());
    let mut after_patch = None;
    let mut done = 0;
    for chunk in stream.chunks(333) {
        done += reader.feed(chunk, &mut map).unwrap();
        if done == 3 && after_patch.is_none() {
            after_patch = Some((
                map.peer_count,
                *map.peers().iter().find(|p| p.id == 1006).unwrap(),
                *map.peers().iter().find(|p| p.id == 1003).unwrap(),
                map.peers().iter().any(|p| p.id == 1050),
            ));
        }
    }
    assert_eq!(done, 3);
    assert!(!reader.keep_alive);
    assert_eq!(reader.feed(&keep_alive, &mut map).unwrap(), 1);
    assert!(reader.keep_alive);
    assert_eq!(reader.feed(&full, &mut map).unwrap(), 1);
    assert!(!reader.keep_alive);
    let (count, patched, changed, added) = after_patch.unwrap();
    assert_eq!(count, 10 - 2 + 1);
    assert_eq!(patched.home_derp, 9);
    assert_eq!(&patched.endpoints[..1], &[([192, 0, 2, 1], 1)]);
    assert!(!patched.online);
    assert_eq!(
        &changed.endpoints[..changed.endpoint_count as usize],
        &[([198, 51, 100, 77], 5555)]
    );
    assert!(added);
    assert_eq!(
        map.peers().iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![1001, 1002]
    );
    assert_eq!(
        map.peer_by_ip(ipv4_of("100.64.0.3/32")).map(|p| p.id),
        Some(1002)
    );
}
