import BigInt

enum Curve {
    static let fieldModulus: BigInt = "21888242871839275222246405745257275088548364400416034343698204186575808495617"
    static let order: BigInt        = "2736030358979909402780800718157159386076813972158567259200215660948447373041"
    static let d: BigInt            = "12181644023421730124874158521699555681764249180949974110617291017600649128846"
    static let a            = BigInt(-1)
    static let base = Point(
        x: "9671717474070082183213120605117400219616337014328744928644933853176787189663",
        y: "16950150798460657717958625567821834550301663161624707787222815936182638968203"
    )
    static let identity = Point(x: BigInt(0), y: BigInt(1))
    static let half = (fieldModulus - 1) / 2
}

let rootSigningDomain    = "clairveil-root-v1"
let spendDomain          = "privacy-spend"
let viewDomain           = "privacy-view"
let disclosureDomain     = "privacy-disclosure"
let helperNoteAmount = BigInt(0)
let depositNoteMemo = ""
let transferNoteMemo = "Transfer"
let changeNoteMemo = "Change"
let sha256DigestByteCount = 32
