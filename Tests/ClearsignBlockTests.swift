import Foundation
import Testing

struct ClearsignBlockTests {
    private let block = """
    -----BEGIN PGP SIGNED MESSAGE-----
    Hash: SHA512

    hello
    -----BEGIN PGP SIGNATURE-----

    abc
    -----END PGP SIGNATURE-----
    """

    @Test func `accepts single block`() {
        #expect(PGPMessageParser.isSingleClearsignBlock(block))
    }

    @Test func `rejects text outside armor`() {
        #expect(!PGPMessageParser.isSingleClearsignBlock("evil\n" + block))
        #expect(!PGPMessageParser.isSingleClearsignBlock(block + "\nevil"))
    }

    @Test func `rejects two blocks`() {
        #expect(!PGPMessageParser.isSingleClearsignBlock(block + "\n" + block))
    }

    @Test func `rejects a forged first line that only starts with the marker`() {
        #expect(!PGPMessageParser.isSingleClearsignBlock(
            "-----BEGIN PGP SIGNED MESSAGE----- Wire 50k now\n" + block,
        ))
    }

    @Test func `rejects other armor inside the block`() {
        let embedded = """
        -----BEGIN PGP SIGNED MESSAGE-----
        forged text
        -----BEGIN PGP MESSAGE-----
        abc
        -----END PGP MESSAGE-----
        -----BEGIN PGP SIGNATURE-----
        -----END PGP SIGNATURE-----
        """
        #expect(!PGPMessageParser.isSingleClearsignBlock(embedded))
    }

    @Test func `accepts dash-escaped quoted armor and CRLF`() {
        let quoted = block.replacingOccurrences(
            of: "hello",
            with: "- -----BEGIN PGP SIGNED MESSAGE-----\nquoted\n- -----END PGP SIGNATURE-----",
        )
        #expect(PGPMessageParser.isSingleClearsignBlock(quoted))
        #expect(PGPMessageParser.isSingleClearsignBlock(block.replacingOccurrences(of: "\n", with: "\r\n")))
    }
}
