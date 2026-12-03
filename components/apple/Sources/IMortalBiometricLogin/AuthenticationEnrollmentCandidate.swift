import Foundation
import CryptoKit

/// I_Mortal PUBLIC syntax candidate. Not attestation, enrollment or a signing grant.
struct AuthenticationEnrollmentCandidate {
    enum Failure: Error { case invalid }
    let kind = "unverified-authentication-enrollment-candidate"
    let record: [String:String]
    private init(record: [String:String]) { self.record=record }
    static func parse(_ wire: Data) throws -> AuthenticationEnrollmentCandidate {
        do {
            guard (1...4096).contains(wire.count), let text=String(data:wire,encoding:.utf8) else { throw Failure.invalid }
            let id="([A-Za-z0-9_-]{1,64})"
            let pattern="\\A\\{\"account\":\""+id+"\",\"authentication_fingerprint\":\"([a-f0-9]{64})\",\"authority_epoch\":\"([1-9][0-9]{0,15})\",\"device\":\""+id+
                "\",\"key_version\":\""+id+"\",\"original_fingerprint\":\"([a-f0-9]{64})\",\"protocol\":\"imortal-authentication-enrollment-v2\",\"public_spki\":\"([A-Za-z0-9_-]{122})\",\"role\":\"account_authentication\",\"scope\":\"(treasury/[A-Za-z0-9_/-]{1,340})\",\"tenant\":\""+id+"\"\\}\\z"
            let regex=try NSRegularExpression(pattern:pattern)
            guard let match=regex.firstMatch(in:text,range:NSRange(text.startIndex...,in:text)) else { throw Failure.invalid }
            func g(_ index:Int) throws -> String {
                guard let range=Range(match.range(at:index),in:text) else { throw Failure.invalid }
                return String(text[range])
            }
            let account=try g(1), fingerprint=try g(2), epoch=try g(3), device=try g(4)
            let version=try g(5), original=try g(6), encoded=try g(7), scope=try g(8), tenant=try g(9)
            guard let number=UInt64(epoch),number<=9007199254740991,original != String(repeating:"0",count:64),original != fingerprint,
                scope=="treasury/\(tenant)/\(account)/account_authentication/\(device)/\(version)",
                let spki=Data(base64Encoded:encoded.replacingOccurrences(of:"-",with:"+").replacingOccurrences(of:"_",with:"/")+"=="),spki.count==91 else { throw Failure.invalid }
            func hex(_ data:Data) -> String { data.map{String(format:"%02x",$0)}.joined() }
            guard hex(Data(spki.prefix(27)))=="3059301306072a8648ce3d020106082a8648ce3d03010703420004",
                spki.base64EncodedString().replacingOccurrences(of:"+",with:"-").replacingOccurrences(of:"/",with:"_").replacingOccurrences(of:"=",with:"")==encoded,
                hex(Data(SHA256.hash(data:spki)))==fingerprint else { throw Failure.invalid }
            let key=try P256.Signing.PublicKey(derRepresentation:spki)
            guard key.derRepresentation==spki else { throw Failure.invalid }
            return AuthenticationEnrollmentCandidate(record:["account":account,"authentication_fingerprint":fingerprint,
                "authority_epoch":epoch,"device":device,"key_version":version,"original_fingerprint":original,
                "protocol":"imortal-authentication-enrollment-v2","public_spki":encoded,"role":"account_authentication",
                "scope":scope,"tenant":tenant])
        } catch { throw Failure.invalid }
    }
}
