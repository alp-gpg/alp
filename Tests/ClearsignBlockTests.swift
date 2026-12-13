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
        #expect(ServicesProvider.isSingleClearsignBlock(block))
    }

    @Test func `rejects text outside armor`() {
        #expect(!ServicesProvider.isSingleClearsignBlock("evil\n" + block))
        #expect(!ServicesProvider.isSingleClearsignBlock(block + "\nevil"))
    }

    @Test func `rejects two blocks`() {
        #expect(!ServicesProvider.isSingleClearsignBlock(block + "\n" + block))
    }
}
