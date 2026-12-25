import Foundation

enum DNSError: Error, CustomStringConvertible {
    case truncated(String)
    case compressionLoop
    case unsupportedLabel
    case invalidQuestion

    var description: String {
        switch self {
        case .truncated(let what): return "truncated \(what)"
        case .compressionLoop: return "compression loop"
        case .unsupportedLabel: return "unsupported label"
        case .invalidQuestion: return "invalid question"
        }
    }
}

struct DNSQuestion {
    let name: String          // lowercased, without trailing dot
    let qtype: UInt16
    let qclass: UInt16
    let raw: Data             // exact question bytes (name + type + class)
}

struct DNSQuery {
    let id: UInt16
    let flags: UInt16
    let qdcount: UInt16
    let question: DNSQuestion
    let packet: Data
}

enum DNSMessage {
    static let typeA: UInt16 = 1
    static let typeAAAA: UInt16 = 28
    static let classIN: UInt16 = 1

    static let flagsResponse: UInt16 = 0x8580   // standard query response, RA=1
    static let flagsNXDomain: UInt16 = 0x8183   // NXDOMAIN, RA=1

    /// Reads a (possibly compressed) DNS name from `packet` at `offset`.
    static func readName(_ packet: Data, offset: Int) throws -> (name: String, endOffset: Int) {
        var labels: [String] = []
        var pos = offset
        var endOffset: Int? = nil
        var jumps = 0

        while true {
            guard pos < packet.count else { throw DNSError.truncated("name") }
            let length = Int(packet[pos])
            if length == 0 {
                pos += 1
                break
            }
            if (length & 0xc0) == 0xc0 {
                guard pos + 1 < packet.count else { throw DNSError.truncated("pointer") }
                if endOffset == nil { endOffset = pos + 2 }
                jumps += 1
                guard jumps <= 16 else { throw DNSError.compressionLoop }
                pos = ((length & 0x3f) << 8) | Int(packet[pos + 1])
                continue
            }
            guard (length & 0xc0) == 0 else { throw DNSError.unsupportedLabel }
            guard pos + 1 + length <= packet.count else { throw DNSError.truncated("label") }
            labels.append(String(decoding: packet[(pos + 1)..<(pos + 1 + length)], as: UTF8.self))
            pos += 1 + length
        }
        return (labels.joined(separator: ".").lowercased(), endOffset ?? pos)
    }

    static func parse(_ packet: Data) throws -> DNSQuery {
        guard packet.count >= 12 else { throw DNSError.truncated("header") }
        let id = readUInt16(packet, 0)
        let flags = readUInt16(packet, 2)
        let qdcount = readUInt16(packet, 4)
        let (name, end) = try readName(packet, offset: 12)
        guard end + 4 <= packet.count else { throw DNSError.truncated("question") }
        let qtype = readUInt16(packet, end)
        let qclass = readUInt16(packet, end + 2)
        let question = DNSQuestion(name: name, qtype: qtype, qclass: qclass, raw: Data(packet[12..<(end + 4)]))
        return DNSQuery(id: id, flags: flags, qdcount: qdcount, question: question, packet: packet)
    }

    static func isStandardQuery(_ query: DNSQuery) -> Bool {
        // QR must be 0 (query) and OPCODE must be 0 (standard query)
        guard (query.flags & 0x8000) == 0 else { return false }
        guard ((query.flags >> 11) & 0x0f) == 0 else { return false }
        return query.qdcount == 1 && query.question.qclass == classIN
    }

    static func buildResponse(id: UInt16, flags: UInt16, question: DNSQuestion, answers: [Data] = []) -> Data {
        var out = Data()
        appendUInt16(id, to: &out)
        appendUInt16(flags, to: &out)
        appendUInt16(1, to: &out)              // QDCOUNT
        appendUInt16(UInt16(answers.count), to: &out) // ANCOUNT
        appendUInt16(0, to: &out)              // NSCOUNT
        appendUInt16(0, to: &out)              // ARCOUNT
        out.append(question.raw)
        for answer in answers { out.append(answer) }
        return out
    }

    static func answerA(id: UInt16, question: DNSQuestion, ipv4: String) -> Data {
        let parts = ipv4.split(separator: ".").compactMap { UInt8($0) }
        guard parts.count == 4 else { return nxdomain(id: id, question: question) }
        var rr = Data()
        appendUInt16(0xc00c, to: &rr)          // pointer to question name
        appendUInt16(typeA, to: &rr)
        appendUInt16(classIN, to: &rr)
        appendUInt32(1, to: &rr)               // TTL 1s (avoid stale cache)
        appendUInt16(4, to: &rr)               // RDLENGTH
        rr.append(contentsOf: parts)
        return buildResponse(id: id, flags: flagsResponse, question: question, answers: [rr])
    }

    static func answerAAAAZero(id: UInt16, question: DNSQuestion) -> Data {
        var rr = Data()
        appendUInt16(0xc00c, to: &rr)
        appendUInt16(typeAAAA, to: &rr)
        appendUInt16(classIN, to: &rr)
        appendUInt32(1, to: &rr)
        appendUInt16(16, to: &rr)
        rr.append(contentsOf: repeatElement(0, count: 16)) // ::
        return buildResponse(id: id, flags: flagsResponse, question: question, answers: [rr])
    }

    static func answerZeroA(id: UInt16, question: DNSQuestion) -> Data {
        answerA(id: id, question: question, ipv4: "0.0.0.0")
    }

    static func noAnswer(id: UInt16, question: DNSQuestion) -> Data {
        buildResponse(id: id, flags: flagsResponse, question: question, answers: [])
    }

    static func nxdomain(id: UInt16, question: DNSQuestion) -> Data {
        buildResponse(id: id, flags: flagsNXDomain, question: question, answers: [])
    }

    static func parseAnswers(_ packet: Data) -> (rcode: UInt16, addresses: [String]) {
        guard packet.count >= 12 else { return (0, []) }
        let flags = readUInt16(packet, 2)
        let rcode = flags & 0x0f
        let qdcount = Int(readUInt16(packet, 4))
        let ancount = Int(readUInt16(packet, 6))
        var pos = 12
        for _ in 0..<qdcount {
            guard let (_, end) = try? readName(packet, offset: pos) else { return (rcode, []) }
            pos = end + 4
        }
        var addresses: [String] = []
        for _ in 0..<ancount {
            guard let (_, end) = try? readName(packet, offset: pos), end + 10 <= packet.count else { break }
            let type = readUInt16(packet, end)
            let rdlength = Int(readUInt16(packet, end + 8))
            let dataStart = end + 10
            guard dataStart + rdlength <= packet.count else { break }
            if type == typeA && rdlength == 4 {
                let bytes = packet[dataStart..<(dataStart + 4)].map(String.init)
                addresses.append(bytes.joined(separator: "."))
            } else if type == typeAAAA && rdlength == 16 {
                let bytes = Array(packet[dataStart..<(dataStart + 16)])
                var groups: [String] = []
                var i = 0
                while i < 16 {
                    let v = (Int(bytes[i]) << 8) | Int(bytes[i + 1])
                    groups.append(String(v, radix: 16))
                    i += 2
                }
                addresses.append(groups.joined(separator: ":"))
            }
            pos = dataStart + rdlength
        }
        return (rcode, addresses)
    }

    private static func readUInt16(_ data: Data, _ offset: Int) -> UInt16 {
        (UInt16(data[offset]) << 8) | UInt16(data[offset + 1])
    }

    private static func readUInt32(_ data: Data, _ offset: Int) -> UInt32 {
        (UInt32(data[offset]) << 24) | (UInt32(data[offset + 1]) << 16)
            | (UInt32(data[offset + 2]) << 8) | UInt32(data[offset + 3])
    }

    private static func appendUInt16(_ value: UInt16, to data: inout Data) {
        data.append(UInt8((value >> 8) & 0xff))
        data.append(UInt8(value & 0xff))
    }

    private static func appendUInt32(_ value: UInt32, to data: inout Data) {
        data.append(UInt8((value >> 24) & 0xff))
        data.append(UInt8((value >> 16) & 0xff))
        data.append(UInt8((value >> 8) & 0xff))
        data.append(UInt8(value & 0xff))
    }
}
