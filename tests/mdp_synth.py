# -*- coding: utf-8 -*-
"""Builders for synthetic CME MDP 3.0 packets (SBE, schema id 1).

Everything here is made up: no real prices, sizes or SecurityIDs.  The byte layouts are the
ones lqscan.py decodes (CME templates_FixBinary.xml, schema id 1).  Template 54 offsets were
cross-checked against the schema v9 messages embedded in the public test suite of
roq-trading/roq-cme (test/mdp.cpp, test/md_instrument_definition.cpp).
"""
import struct

NS = 1_000_000_000
T0 = 1_700_000_000 * NS          # 2023-11-14 22:13:20 UTC; every synthetic capture starts here
SID = 1001                       # a made-up SecurityID
I32NULL = 2147483647
I64NULL = 9223372036854775807

# MDUpdateAction
NEW, CHANGE, DELETE, DELETE_THRU, DELETE_FROM, OVERLAY = range(6)
BID, OFFER, RESET = "0", "1", "J"
NO_AGGRESSOR, AGGRESSOR_BUY, AGGRESSOR_SELL = 0, 1, 2


def price(px):
    """float price -> PRICE mantissa (units of 1e-9).  An int of 2**53 or more is taken to be a mantissa
    already, which is how the null sentinels (I64NULL) are passed through."""
    return px if isinstance(px, int) and px >= 1 << 53 else round(px * 1e9)


def entry46(px, sz, sid=SID, level=1, action=NEW, etype=BID, rptseq=1):
    """32-byte NoMDEntries entry of template 46 (MDIncrementalRefreshBook)."""
    return struct.pack("<qiiIiBBBix", price(px), sz, sid, rptseq, 0, level, action, ord(etype), 0)


def entry48(px, sz, sid=SID, aggressor=NO_AGGRESSOR, action=NEW, trade_id=1, rptseq=1):
    """32-byte NoMDEntries entry of template 48 (MDIncrementalRefreshTradeSummary)."""
    return struct.pack("<qiiIiBBI2x", price(px), sz, sid, rptseq, 0, aggressor, action, trade_id)


def message(tmpl, t, entries, mei=0, version=13):
    """SBE message with the 46/48 root block followed by one NoMDEntries group."""
    body = struct.pack("<QBxx", t, mei) + struct.pack("<HB", 32, len(entries)) + b"".join(entries)
    return struct.pack("<HHHHH", 10 + len(body), 11, tmpl, 1, version) + body


def book(t, *entries, mei=0):
    return message(46, t, entries, mei)


def trades(t, *entries, mei=0):
    return message(48, t, entries, mei)


def message54(sid=SID, symbol="ZZZ6", group="ZZ", asset="ZZ", year=2026, month=12, day=0xFF, week=0xFF,
              tick=0.25, display_factor=1.0, multiplier=50, open_interest=I32NULL, cleared=I32NULL,
              update_action="A", block=224, version=13):
    """MDInstrumentDefinitionFuture54 (root block 224 bytes, 216 before schema v10) followed by an
    empty NoEvents group.  Only the fields lqscan reads are filled in; the rest stay null/zero.
    day / week: 1..31 respectively 1..5 for a dated / weekly contract, 0xFF (none) for a monthly one."""
    b = bytearray(block)
    struct.pack_into("<I", b, 1, 1)                               # TotNumReports
    b[5] = ord(update_action)                                    # SecurityUpdateAction
    struct.pack_into("<Q", b, 6, T0)                             # LastUpdateTime
    b[14] = 17                                                   # MDSecurityTradingStatus = ReadyToTrade
    struct.pack_into("<h", b, 15, 386)                           # ApplID
    b[17], b[18] = 78, 16                                        # MarketSegmentID, UnderlyingProduct
    b[19:23] = b"XNYM"                                           # SecurityExchange
    b[23:29] = group.encode("ascii").ljust(6, b"\0")             # SecurityGroup
    b[29:35] = asset.encode("ascii").ljust(6, b"\0")             # Asset
    b[35:55] = symbol.encode("ascii").ljust(20, b"\0")           # Symbol
    struct.pack_into("<i", b, 55, sid)                           # SecurityID
    b[59:65] = b"FUT\0\0\0"                                      # SecurityType
    b[65:71] = b"FXXXXX"                                         # CFICode
    struct.pack_into("<HBBB", b, 71, year, month, day, week)     # MaturityMonthYear
    b[76:79] = b"USD"                                            # Currency
    b[82] = ord("F")                                             # MatchAlgorithm
    struct.pack_into("<II", b, 83, 1, 999)                       # MinTradeVol, MaxTradeVol
    struct.pack_into("<q", b, 91, price(tick))                   # MinPriceIncrement
    struct.pack_into("<q", b, 99, price(display_factor))         # DisplayFactor
    b[107:110] = b"\xff\xff\xff"                                 # Main/SubFraction, PriceDisplayFormat
    b[110:113] = b"MWH"                                          # UnitOfMeasure (30 bytes)
    struct.pack_into("<q", b, 140, 1_000 * NS)                   # UnitOfMeasureQty (Decimal9)
    b[156] = 3                                                   # SettlPriceType
    struct.pack_into("<i", b, 157, open_interest)                # OpenInterestQty
    struct.pack_into("<i", b, 161, cleared)                      # ClearedVolume
    struct.pack_into("<q", b, 165, I64NULL)                      # HighLimitPrice (null)
    struct.pack_into("<i", b, 189, I32NULL)                      # DecayQuantity (null)
    struct.pack_into("<H", b, 193, 0xFFFF)                       # DecayStartDate (null)
    struct.pack_into("<i", b, 195, I32NULL)                      # OriginalContractSize (null)
    struct.pack_into("<i", b, 199, multiplier)                   # ContractMultiplier
    b[203], b[204] = 127, 127                                    # ContractMultiplierUnit, FlowScheduleType
    struct.pack_into("<q", b, 205, I64NULL)                      # MinPriceIncrementAmount (null)
    b[213] = ord("N")                                            # UserDefinedInstrument
    struct.pack_into("<H", b, 214, 19418)                        # TradingReferenceDate
    body = bytes(b) + struct.pack("<HB", 22, 0)                  # + empty NoEvents group
    return struct.pack("<HHHHH", 10 + len(body), block, 54, 1, version) + body


def mdp_packet(seq, sending_time, *messages):
    """MDP 3.0 packet: 12-byte header (SequenceNumber u32, SendingTime u64) + SBE messages."""
    return struct.pack("<IQ", seq, sending_time) + b"".join(messages)


def frame(payload, dport=14310, linktype=1, vlan=None):
    """Wrap an MDP packet in UDP/IPv4 and a link layer: 1 Ethernet (optionally 802.1Q tagged),
    101 raw IP, 113 Linux SLL, 276 Linux SLL2."""
    datagram = struct.pack(">HHHH", 33333, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(datagram), 1, 0, 64, 17, 0,
                     bytes([10, 0, 0, 1]), bytes([239, 0, 0, 1])) + datagram
    if linktype == 1:
        hdr = bytes(6) + bytes(6) + struct.pack(">H", 0x8100 if vlan is not None else 0x0800)
        if vlan is not None:                                    # 802.1Q: TPID + TCI, then the real ethertype
            hdr += struct.pack(">HH", vlan, 0x0800)
        return hdr + ip
    if linktype == 101:
        return ip
    if linktype == 113:
        return struct.pack(">HHH8sH", 0, 1, 6, bytes(8), 0x0800) + ip
    if linktype == 276:
        return struct.pack(">HHIHBB8s", 0x0800, 0, 1, 1, 0, 6, bytes(8)) + ip
    raise ValueError("unsupported linktype %r" % (linktype,))


def pcap(records, linktype=1, endian="<", nano=False):
    """Classic pcap file.  records: iterable of (capture time in ns, frame bytes)."""
    magic = 0xa1b23c4d if nano else 0xa1b2c3d4     # packed with `endian`, as lqscan expects
    out = [struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)]
    for ts, f in records:
        sec, rem = divmod(ts, NS)
        frac = rem if nano else rem // 1000
        out.append(struct.pack(endian + "IIII", sec, frac, len(f), len(f)) + f)
    return b"".join(out)


def capture(*packets, linktype=1, endian="<", nano=False, vlan=None):
    """Build a pcap from (capture time, MDP packet payload[, dport]) tuples."""
    recs = []
    for i, spec in enumerate(packets):
        ts, payload = spec[0], spec[1]
        dport = spec[2] if len(spec) > 2 else 14310
        recs.append((ts, frame(payload, dport, linktype, vlan)))
    return pcap(recs, linktype, endian, nano)


def two_sided(t, bid=100.0, ask=101.0, sz=10, sid=SID, rptseq=1):
    """One book message that creates a two-sided level-1 quote for `sid`."""
    return book(t, entry46(bid, sz, sid, 1, NEW, BID, rptseq), entry46(ask, sz, sid, 1, NEW, OFFER, rptseq))
