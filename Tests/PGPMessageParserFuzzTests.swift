import Foundation
import Testing

/// Mutation fuzzing of `PGPMessageParser`: mangled messages must never crash
/// it, and whatever it returns must keep the guarantees decode relies on
/// (only a whole armor block goes to gpg; nothing outside one clearsign block
/// rides along as signed; the signed MIME part has canonical line endings).
@Suite("PGP Message Parser fuzzing")
struct PGPMessageParserFuzzTests {
    /// shortcut: a fixed, seeded 20 000 mutations per run (about a second);
    /// raise the count locally for a deeper run after changing the parser.
    static let iterations = 20000

    static let seeds: [String] = [
        """
        From: a@x.test\r\nContent-Type: multipart/encrypted; boundary="B"; protocol="application/pgp-encrypted"\r
        \r\n--B\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--B\r
        Content-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nhQIMA4kK\r
        -----END PGP MESSAGE-----\r\n--B--\r\n
        """,
        """
        From: a@x.test\nContent-Type: multipart/signed; boundary="S"; micalg=pgp-sha256;
         protocol="application/pgp-signature"\n\n--S\nContent-Type: text/plain\n\nhello\n--S
        Content-Type: application/pgp-signature\n\n-----BEGIN PGP SIGNATURE-----\n\niQEz\n-----END PGP SIGNATURE-----
        --S--\n
        """,
        """
        From: a@x.test\nContent-Type: text/plain\n\n-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n
        hello\n- -----BEGIN PGP MESSAGE-----\n-----BEGIN PGP SIGNATURE-----\n\niQEz\n-----END PGP SIGNATURE-----\n
        """,
        """
        From: a@x.test\nContent-Type: text/plain; charset=utf-8\n\n-----BEGIN PGP MESSAGE-----\n\nhQIMA4kK
        -----END PGP MESSAGE-----\n
        """,
    ]

    /// Pieces that steer mutations toward the parser's decisions.
    static let tokens = [
        "\r\n", "\n", "--B", "--S", "--B--", "\n\n", " ", "\t", "Content-Type: text/plain\n",
        "Content-Type: multipart/mixed; boundary=\"B\"\n", "protocol=\"application/pgp-signature\"",
        "-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----", "-----BEGIN PGP SIGNED MESSAGE-----",
        "-----BEGIN PGP SIGNATURE-----", "-----END PGP SIGNATURE-----", "\u{0}", "\u{FF}", "é",
    ].map { [UInt8]($0.utf8) }

    /// SplitMix64: deterministic, so a failure reproduces.
    struct Generator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }

        mutating func below(_ n: Int) -> Int { Int(next() % UInt64(max(n, 1))) }
    }

    static func mutate(_ input: [UInt8], _ g: inout Generator) -> [UInt8] {
        var bytes = input
        for _ in 0 ... g.below(3) {
            let at = g.below(bytes.count + 1)
            switch g.below(6) {
            case 0 where !bytes.isEmpty: bytes[min(at, bytes.count - 1)] = UInt8(truncatingIfNeeded: g.next())
            case 1: bytes.insert(contentsOf: tokens[g.below(tokens.count)], at: at)
            case 2 where at < bytes.count: bytes.removeSubrange(at ..< min(bytes.count, at + 1 + g.below(16)))
            case 3 where at < bytes.count:
                let slice = bytes[at ..< min(bytes.count, at + 1 + g.below(64))]
                bytes.insert(contentsOf: slice, at: g.below(bytes.count + 1))
            case 4: bytes = Array(bytes.prefix(at))
            default: bytes.insert(contentsOf: tokens[g.below(tokens.count)], at: at)
            }
        }
        return bytes
    }

    @Test
    func `the seeds parse as their kinds`() {
        let kinds = Self.seeds.map { PGPMessageParser().parse(Data($0.utf8)) }
        if case .mime = kinds[0] {} else { Issue.record("seed 0: \(String(describing: kinds[0]))") }
        if case .mimeSignature = kinds[1] {} else { Issue.record("seed 1: \(String(describing: kinds[1]))") }
        if case .inlineSigned = kinds[2] {} else { Issue.record("seed 2: \(String(describing: kinds[2]))") }
        if case .inline = kinds[3] {} else { Issue.record("seed 3: \(String(describing: kinds[3]))") }
    }

    @Test
    func `mutated messages keep the parser's guarantees`() {
        let parser = PGPMessageParser()
        let seeds = Self.seeds.map { [UInt8]($0.utf8) }
        let begin = Data(PGPMessageParser.beginPGPMessage.utf8), end = Data(PGPMessageParser.endPGPMessage.utf8)
        let beginSig = Data(PGPMessageParser.beginPGPSignature.utf8)
        let endSig = Data(PGPMessageParser.endPGPSignature.utf8)
        var g = Generator(state: 0x416C_7046_757A_7A31)
        var accepted = 0
        for i in 0 ..< Self.iterations {
            let input = Data(Self.mutate(seeds[i % seeds.count], &g))
            let result = parser.parse(input)
            var problem: String?
            switch result {
            case .none:
                continue
            case let .mime(cipher):
                if cipher.isEmpty { problem = "empty ciphertext" }
            case let .inline(cipher):
                if !cipher.starts(with: begin) || !cipher.suffix(end.count).elementsEqual(end) {
                    problem = "inline ciphertext is not one whole armor block"
                }
            case let .inlineSigned(body):
                let text = String(data: body, encoding: .utf8) ?? String(data: body, encoding: .isoLatin1) ?? ""
                if !PGPMessageParser.isSingleClearsignBlock(text) { problem = "text outside the clearsign block" }
            case let .mimeSignature(body, signature):
                if !signature.starts(with: beginSig) || !signature.suffix(endSig.count).elementsEqual(endSig) {
                    problem = "signature is not one whole armor block"
                } else if zip(body, body.dropFirst()).contains(where: { $0 != 0x0D && $1 == 0x0A })
                    || body.first == 0x0A
                {
                    problem = "bare LF in the signed part"
                }
            }
            accepted += 1
            if problem == nil, String(describing: parser.parse(input)) != String(describing: result) {
                problem = "not deterministic"
            }
            if let problem {
                Issue.record("iteration \(i): \(problem)\n\(input.base64EncodedString())")
                return
            }
        }
        // Mutations that never get past the parser would test nothing.
        #expect(accepted > Self.iterations / 10)
    }
}
