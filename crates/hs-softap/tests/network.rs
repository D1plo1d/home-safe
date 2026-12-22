//! A phone's side of the device's own network, written out by hand.

use hs_softap::{MAX_CLIENTS, MAX_FRAME_LEN, Received, SoftAp};

const DEVICE_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const DEVICE: [u8; 4] = [10, 72, 83, 1];
const ALL: [u8; 6] = [255; 6];

fn phone(n: u8) -> [u8; 6] {
    [6, 0, 0, 0, 0, n]
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|p| u32::from(p[0]) << 8 | u32::from(*p.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn udp(
    macs: ([u8; 6], [u8; 6]),
    from: ([u8; 4], u16),
    to: ([u8; 4], u16),
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = [&macs.1[..], &macs.0, &[8, 0]].concat();
    let total = (28 + payload.len()) as u16;
    frame.extend([0x45, 0]);
    frame.extend(total.to_be_bytes());
    frame.extend([0, 0, 0, 0, 64, 17, 0, 0]);
    frame.extend(from.0);
    frame.extend(to.0);
    frame.extend(from.1.to_be_bytes());
    frame.extend(to.1.to_be_bytes());
    frame.extend((8 + payload.len() as u16).to_be_bytes());
    frame.extend([0, 0]);
    frame.extend(payload);
    // As Ethernet pads short frames.
    while frame.len() < 60 {
        frame.push(0);
    }
    frame
}

/// The parts of a frame the device sent, its checksums checked.
struct Sent {
    mac: [u8; 6],
    from_port: u16,
    to: ([u8; 4], u16),
    payload: Vec<u8>,
}

fn parse(frame: &[u8]) -> Sent {
    assert_eq!(frame[6..14], [2, 0, 0, 0, 0, 1, 8, 0]);
    let packet = &frame[14..];
    assert_eq!(checksum(&packet[..20]), 0xffff, "the IP header's checksum");
    let udp = &packet[20..];
    let mut pseudo = packet[12..20].to_vec();
    pseudo.extend([0, 17]);
    pseudo.extend(&udp[4..6]);
    pseudo.extend(udp);
    assert_eq!(checksum(&pseudo), 0xffff, "the UDP checksum");
    assert_eq!(usize::from(udp[4]) << 8 | usize::from(udp[5]), udp.len());
    assert_eq!(packet[12..16], DEVICE);
    Sent {
        mac: frame[..6].try_into().unwrap(),
        from_port: u16::from_be_bytes([udp[0], udp[1]]),
        to: (
            packet[16..20].try_into().unwrap(),
            u16::from_be_bytes([udp[2], udp[3]]),
        ),
        payload: udp[8..].to_vec(),
    }
}

fn reply(ap: &mut SoftAp, mut frame: Vec<u8>) -> Option<Vec<u8>> {
    let mut out = [0u8; MAX_FRAME_LEN];
    match ap.receive(&mut frame, &mut out) {
        Received::Reply(n) => Some(out[..n].to_vec()),
        Received::Nothing => None,
        Received::Udp { .. } => panic!("not a packet for the device"),
    }
}

fn dhcp(mac: [u8; 6], broadcast: bool, options: &[u8]) -> Vec<u8> {
    let mut message = vec![0u8; 236];
    message[..3].copy_from_slice(&[1, 1, 6]);
    message[4..8].copy_from_slice(b"exch");
    message[10] = if broadcast { 0x80 } else { 0 };
    message[28..34].copy_from_slice(&mac);
    message.extend([99, 130, 83, 99]);
    message.extend(options);
    message.push(255);
    udp((mac, ALL), ([0; 4], 68), ([255; 4], 67), &message)
}

fn option(message: &[u8], code: u8) -> Option<&[u8]> {
    let mut rest = &message[240..];
    while rest[0] != 255 {
        let length = usize::from(rest[1]);
        if rest[0] == code {
            return Some(&rest[2..2 + length]);
        }
        rest = &rest[2 + length..];
    }
    None
}

/// Joins as a phone does, and returns its address.
fn join(ap: &mut SoftAp, mac: [u8; 6]) -> [u8; 4] {
    let offer = parse(&reply(ap, dhcp(mac, false, &[53, 1, 1])).unwrap());
    assert_eq!(option(&offer.payload, 53), Some(&[2][..]));
    let address: [u8; 4] = offer.payload[16..20].try_into().unwrap();
    let mut request = vec![53, 1, 3, 50, 4];
    request.extend(address);
    request.extend([54, 4]);
    request.extend(DEVICE);
    let ack = parse(&reply(ap, dhcp(mac, false, &request)).unwrap());
    assert_eq!(option(&ack.payload, 53), Some(&[5][..]));
    assert_eq!(ack.payload[16..20], address);
    address
}

#[test]
fn a_phone_gets_an_address() {
    let mut ap = SoftAp::new(DEVICE_MAC, DEVICE);
    let offer = parse(&reply(&mut ap, dhcp(phone(1), false, &[53, 1, 1])).unwrap());
    assert_eq!((offer.mac, offer.from_port), (phone(1), 67));
    assert_eq!(offer.to, ([10, 72, 83, 2], 68));
    let message = &offer.payload;
    assert_eq!(message[..3], [2, 1, 6]);
    assert_eq!(&message[4..8], b"exch");
    assert_eq!(option(message, 1), Some(&[255, 255, 255, 0][..]));
    for code in [3, 6, 54] {
        assert_eq!(option(message, code), Some(&DEVICE[..]), "option {code}");
    }
    assert_eq!(join(&mut ap, phone(1)), [10, 72, 83, 2]);
    // The same again for the same phone, another for another.
    assert_eq!(join(&mut ap, phone(1)), [10, 72, 83, 2]);
    assert_eq!(join(&mut ap, phone(2)), [10, 72, 83, 3]);
    // One that can only hear broadcasts is answered with one.
    let offer = parse(&reply(&mut ap, dhcp(phone(3), true, &[53, 1, 1])).unwrap());
    assert_eq!((offer.mac, offer.to.0), (ALL, [255; 4]));
}

#[test]
fn a_phone_that_remembers_an_address() {
    let mut ap = SoftAp::new(DEVICE_MAC, DEVICE);
    // From before the device restarted: it can have it back.
    let ours = [53, 1, 3, 50, 4, 10, 72, 83, 5];
    let ack = parse(&reply(&mut ap, dhcp(phone(1), false, &ours)).unwrap());
    assert_eq!(option(&ack.payload, 53), Some(&[5][..]));
    // From its home network: no, ask again.
    let home = [53, 1, 3, 50, 4, 192, 168, 1, 20];
    let nak = parse(&reply(&mut ap, dhcp(phone(2), false, &home)).unwrap());
    assert_eq!(option(&nak.payload, 53), Some(&[6][..]));
    assert_eq!((nak.mac, nak.to.0), (ALL, [255; 4]));
    // Choosing another server is none of this one's business.
    let other = [53, 1, 3, 54, 4, 192, 168, 1, 1];
    assert_eq!(reply(&mut ap, dhcp(phone(2), false, &other)), None);
}

#[test]
fn the_ninth_phone_gets_the_first_ones_address() {
    let mut ap = SoftAp::new(DEVICE_MAC, DEVICE);
    for n in 0..MAX_CLIENTS as u8 {
        assert_eq!(join(&mut ap, phone(n)), [10, 72, 83, 2 + n]);
    }
    assert_eq!(join(&mut ap, phone(100)), [10, 72, 83, 2]);
    assert_eq!(join(&mut ap, phone(101)), [10, 72, 83, 3]);
}

#[test]
fn the_device_says_where_it_is() {
    let mut ap = SoftAp::new(DEVICE_MAC, DEVICE);
    let ask = |target: [u8; 4]| {
        let mut frame = [&ALL[..], &phone(1), &[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]].concat();
        frame.extend(phone(1));
        frame.extend([10, 72, 83, 2]);
        frame.extend([0; 6]);
        frame.extend(target);
        frame
    };
    let answer = reply(&mut ap, ask(DEVICE)).unwrap();
    assert_eq!(answer[..6], phone(1));
    assert_eq!(answer[12..22], [8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
    assert_eq!(answer[22..28], DEVICE_MAC);
    assert_eq!(answer[28..32], DEVICE);
    assert_eq!(answer[32..38], phone(1));
    assert_eq!(answer[38..42], [10, 72, 83, 2]);
    // Nobody else's address, least of all the phone's own: that is how it
    // checks that no one has it.
    assert_eq!(reply(&mut ap, ask([10, 72, 83, 2])), None);
}

#[test]
fn packets_go_back_from_the_port_they_came_to() {
    let mut ap = SoftAp::new(DEVICE_MAC, DEVICE);
    let ip = join(&mut ap, phone(1));
    let mut out = [0u8; MAX_FRAME_LEN];
    for port in [22_971, 22_972] {
        let mut frame = udp(
            (phone(1), DEVICE_MAC),
            (ip, 50_000),
            (DEVICE, port),
            b"hello",
        );
        assert_eq!(
            ap.receive(&mut frame, &mut out),
            Received::Udp {
                from: (ip, 50_000),
                port,
                payload: &mut b"hello".to_vec(),
            }
        );
        let n = ap.send((ip, 50_000), b"and back", &mut out).unwrap();
        let sent = parse(&out[..n]);
        assert_eq!((sent.mac, sent.from_port), (phone(1), port));
        assert_eq!(sent.to, (ip, 50_000));
        assert_eq!(sent.payload, b"and back");
    }
    // The largest there is, and no larger.
    assert!(ap.send((ip, 1), &[7; 1472], &mut out).is_some());
    let mut large = [0u8; 2000];
    assert!(ap.send((ip, 1), &[7; 1473], &mut large).is_none());
    // Not to anyone who is not here.
    assert!(ap.send(([10, 72, 83, 3], 1), b"x", &mut out).is_none());
    assert!(ap.send(([192, 168, 1, 2], 1), b"x", &mut out).is_none());
}

#[test]
fn nobody_takes_anothers_address() {
    let mut ap = SoftAp::new(DEVICE_MAC, DEVICE);
    let ip = join(&mut ap, phone(1));
    let mut out = [0u8; MAX_FRAME_LEN];
    let mut frame = udp((phone(2), DEVICE_MAC), (ip, 9), (DEVICE, 22_972), b"mine");
    assert_eq!(ap.receive(&mut frame, &mut out), Received::Nothing);
}

#[test]
fn no_name_exists_here() {
    let mut ap = SoftAp::new(DEVICE_MAC, DEVICE);
    let ip = join(&mut ap, phone(1));
    let mut query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01".to_vec();
    let question = b"\x07example\x03com\x00\x00\x01\x00\x01";
    query.extend(question);
    // An option after the question, as resolvers send.
    query.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    let frame = udp((phone(1), DEVICE_MAC), (ip, 5353), (DEVICE, 53), &query);
    let sent = parse(&reply(&mut ap, frame).unwrap());
    assert_eq!((sent.from_port, sent.to), (53, (ip, 5353)));
    assert_eq!(
        sent.payload[..12],
        [0x12, 0x34, 0x85, 0x83, 0, 1, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(&sent.payload[12..], question);
}

#[test]
fn nonsense_is_survived() {
    let mut ap = SoftAp::new(DEVICE_MAC, DEVICE);
    let ip = join(&mut ap, phone(1));
    let good = [
        dhcp(phone(1), false, &[53, 1, 3, 50, 4, 10, 72, 83, 2]),
        udp((phone(1), DEVICE_MAC), (ip, 9), (DEVICE, 22_972), b"hello"),
        udp(
            (phone(1), DEVICE_MAC),
            (ip, 9),
            (DEVICE, 53),
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01",
        ),
        [&ALL[..], &[8, 6], &[0; 28]].concat(),
    ];
    let mut out = [0u8; MAX_FRAME_LEN];
    let mut x = 1u32;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x as usize
    };
    for round in 0..200_000 {
        let mut frame = good[round % good.len()].clone();
        for _ in 0..1 + next() % 4 {
            let at = 12 + next() % (frame.len() - 12);
            frame[at] = next() as u8;
        }
        frame.truncate(next() % (frame.len() + 1));
        ap.receive(&mut frame, &mut out);
        ap.receive(&mut frame, &mut out[..next() % 400]);
    }
}
