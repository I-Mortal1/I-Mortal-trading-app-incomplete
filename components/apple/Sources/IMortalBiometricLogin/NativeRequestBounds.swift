import Foundation

// I_Mortal: bound typed WebKit input before allocating its serialized form.
// This is a resource check; protected action authorization remains separate.
internal enum NativeRequestBounds {
    static func allows(_ root: Any) -> Bool {
        let byteLimit = 32768
        let nodeLimit = 20000
        var pending: [(Any, Int)] = [(root, 0)]
        var nodes = 0
        var textBytes = 0
        while let (item, depth) = pending.popLast() {
            nodes += 1
            guard nodes <= nodeLimit, depth <= 32 else { return false }
            if let object = item as? [String: Any] {
                guard object.count <= nodeLimit - nodes - pending.count else { return false }
                for (key, value) in object {
                    textBytes += key.utf8.prefix(byteLimit - textBytes + 1).count
                    guard textBytes <= byteLimit else { return false }
                    pending.append((value, depth + 1))
                }
            } else if let array = item as? [Any] {
                guard array.count <= nodeLimit - nodes - pending.count else { return false }
                for value in array { pending.append((value, depth + 1)) }
            } else if let text = item as? String {
                textBytes += text.utf8.prefix(byteLimit - textBytes + 1).count
                guard textBytes <= byteLimit else { return false }
            } else if let number = item as? NSNumber {
                guard number.doubleValue.isFinite else { return false }
            } else if !(item is NSNull) {
                return false
            }
        }
        return true
    }
}
