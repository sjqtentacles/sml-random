(* Tests for what was added after the first release: pinned values for the
   original functions, functor RandomFn, the draw and token helpers, state
   access, SplittableRandom, HmacDrbg and SecureRandom.

   Expected values were produced by an independent emulation written for
   this test suite (Python integers for SplitMix64 and the draw layer,
   hashlib/hmac for SHA-256, HMAC and HMAC_DRBG), except where a published
   vector is cited. All test inputs are made up here. *)

structure RandomExtTests =
struct
  open Harness

  structure R = Random
  structure S = SplittableRandom
  structure F = RandomFn (Random)
  structure D = HmacDrbg
  structure SR = SecureRandom

  (* A source that is not SplitMix: word i is i * K folded once, i = 1, 2, ... *)
  structure Counter =
  struct
    type t = Word64.word
    fun nextWord (c : t) =
      let val w = c * 0wxD1342543DE82EF95
      in (Word64.xorb (w, Word64.>> (w, 0w29)), c + 0w1) end
  end
  structure C = RandomFn (Counter)

  fun hx w = StringCvt.padLeft #"0" 16 (String.map Char.toLower (Word64.fmt StringCvt.HEX w))
  fun hex s =
    String.translate
      (fn c => StringCvt.padLeft #"0" 2 (String.map Char.toLower (Int.fmt StringCvt.HEX (Char.ord c)))) s
  fun unhex s =
    CharVector.tabulate (String.size s div 2, fn i =>
      Char.chr (valOf (StringCvt.scanString (Int.scan StringCvt.HEX) (String.substring (s, 2 * i, 2)))))
  fun sha s = hex (D.sha256 s)
  (* made-up test bytes: (i * a + b) mod 256 *)
  fun data (n, a, b) = CharVector.tabulate (n, fn i => Char.chr ((i * a + b) mod 256))
  fun large s = valOf (IntInf.fromString s)

  (* n draws with f, in order, and the generator after them *)
  fun draws f n g =
    let
      fun go (0, g, acc) = (List.rev acc, g)
        | go (k, g, acc) = let val (x, g') = f g in go (k - 1, g', x :: acc) end
    in
      go (n, g, [])
    end
  fun next nw g = hx (#1 (nw g))
  fun raisesDomain th = (ignore (th ()); false) handle Domain => true | _ => false

  val minInt = ref (valOf Int.minInt)
  val maxInt = ref (valOf Int.maxInt)

  fun pinned () =
    let
      val () = section "pinned values for the original functions"
      val (ws, _) = draws R.nextWord 3 (R.fromSeed 0w0)
      val () = checkString "seed 0 words, zero-padded"
                 ("e220a8397b1dcdaf 6e789e6aa1b965f4 06c45d188009454f",
                  String.concatWith " " (List.map hx ws))
      val () = checkString "bytes seed 5" ("5af84745c544212b", hex (#1 (R.bytes (R.fromSeed 0w5) 8)))
      val () = checkString "token AB seed 2"
                 ("AABABBABBABBBABBAAABBBBAAAAABABB", #1 (R.token (R.fromSeed 0w2) "AB" 32))
      val () = checkString "hexToken seed 42" ("532426d45efe67c2", #1 (R.hexToken (R.fromSeed 0w42) 16))
      val () = checkString "hexToken seed 1" ("17eb9055861e0a8b", #1 (R.hexToken (R.fromSeed 0w1) 16))
      val (bs, _) = draws R.nextByte 4 (R.fromSeed 0w9)
      val () = checkIntList "nextByte seed 9" ([100, 98, 182, 96], List.map Char.ord bs)
      val (xs, _) = draws (fn g => R.nextInt g 6) 2000 (R.fromSeed 0w7)
      val () = checkIntList "nextInt 6 counts over 2000 draws, seed 7"
                 ([371, 329, 335, 323, 314, 328],
                  List.tabulate (6, fn v => List.length (List.filter (fn x => x = v) xs)))
      val (ys, _) = draws (fn g => R.nextInt g 1073741823) 4 (R.fromSeed 0w11)
      val () = checkIntList "nextInt 2^30 - 1, seed 11"
                 ([659931798, 118785775, 1005980472, 736622684], ys)
      val (rs, _) = draws R.nextReal 3 (R.fromSeed 0w3)
      val () = checkBool "nextReal is the top 53 bits over 2^53"
                 (true,
                  ListPair.allEq (fn (r, m) => Real.== (r * 9007199254740992.0, Real.fromLargeInt (large m)))
                    (rs, ["1021869836427313", "6307683213733941", "5521185103809051"]))
      val () = checkString "bytes 0" ("", #1 (R.bytes (R.fromSeed 0w1) 0))
      val () = checkString "token 0" ("", #1 (R.token (R.fromSeed 0w1) "xyz" 0))
      val () = checkString "bytes 0 takes no word"
                 (next R.nextWord (R.fromSeed 0w1), next R.nextWord (#2 (R.bytes (R.fromSeed 0w1) 0)))
      val () = checkBool "bytes ~1 raises Domain" (true, raisesDomain (fn () => R.bytes (R.fromSeed 0w1) ~1))
      val () = checkBool "token ~1 raises Domain" (true, raisesDomain (fn () => R.token (R.fromSeed 0w1) "ab" ~1))
      val () = checkBool "hexToken ~1 raises Domain" (true, raisesDomain (fn () => R.hexToken (R.fromSeed 0w1) ~1))
      val () = checkBool "nextInt ~3 raises Domain" (true, raisesDomain (fn () => R.nextInt (R.fromSeed 0w1) ~3))
      val () = checkBool "nextInt minInt raises Domain"
                 (true, raisesDomain (fn () => R.nextInt (R.fromSeed 0w1) (!minInt)))
      val () = checkBool "token empty alphabet raises Domain"
                 (true, raisesDomain (fn () => R.token (R.fromSeed 0w1) "" 0))
      val (b100k, _) = R.bytes (R.fromSeed 0w35) 100000
      val () = checkString "bytes 100000, seed 35"
                 ("3c342122fb9551b3b515e2850235875d0c0589eae923e3c480ecd98ea1cc8369", sha b100k)
    in
      ()
    end

  (* RandomFn over Random's own nextWord must reproduce Random exactly. *)
  fun functorAgrees () =
    let
      val () = section "RandomFn (Random) agrees with Random"
      fun seeds f = List.all f (List.tabulate (300, fn i => R.fromSeed (Word64.fromInt (i * 7919 + 1))))
      fun same eq (a, g1) (b, g2) = eq (a, b) andalso R.eq (g1, g2)
      val bounds = [1, 2, 3, 6, 7, 10, 16, 255, 256, 1000, 65537, 1073741823, 1073741824, !maxInt]
      val () = checkBool "nextInt" (true, seeds (fn g =>
                 List.all (fn b => same (op =) (R.nextInt g b) (F.nextInt g b)) bounds))
      val () = checkBool "nextInt at the rejection boundary" (true,
                 List.all (fn b => same (op =) (R.nextInt (R.fromSeed 0wx64B7F4BAC4D723AF) b)
                                               (F.nextInt (R.fromSeed 0wx64B7F4BAC4D723AF) b))
                   [3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 1073741824])
      val () = checkBool "nextReal (same bits)" (true, seeds (fn g => same Real.== (R.nextReal g) (F.nextReal g)))
      val () = checkBool "nextByte" (true, seeds (fn g => same (op =) (R.nextByte g) (F.nextByte g)))
      val () = checkBool "bytes" (true, seeds (fn g => same (op =) (R.bytes g 37) (F.bytes g 37)))
      val () = checkBool "token" (true, seeds (fn g =>
                 same (op =) (R.token g "abcdefghijklm" 29) (F.token g "abcdefghijklm" 29)))
      val () = checkBool "hexToken" (true, seeds (fn g => same (op =) (R.hexToken g 33) (F.hexToken g 33)))
      val () = checkBool "Domain cases" (true,
                 raisesDomain (fn () => F.nextInt (R.fromSeed 0w1) 0)
                 andalso raisesDomain (fn () => F.bytes (R.fromSeed 0w1) ~1)
                 andalso raisesDomain (fn () => F.token (R.fromSeed 0w1) "" 3)
                 andalso raisesDomain (fn () => F.token (R.fromSeed 0w1) "ab" ~1)
                 andalso raisesDomain (fn () => F.hexToken (R.fromSeed 0w1) ~1))
      (* the functor over a source of another kind, against the Python
         emulation of the draw layer over the same counter *)
      val (xs, c) = draws (fn c => C.nextInt c 6) 12 (0w1 : Word64.word)
      val () = checkIntList "counter source: nextInt 6" ([3, 1, 1, 1, 1, 3, 3, 3, 5, 3, 3, 5], xs)
      val (tok, c) = C.hexToken c 20
      val () = checkString "counter source: hexToken 20" ("37bfb73f364e864e064e", tok)
      val (sh, c) = C.shuffle c (List.tabulate (8, fn i => i))
      val () = checkIntList "counter source: shuffle" ([1, 2, 5, 7, 3, 6, 4, 0], sh)
      val (ph, c) = C.packedHexToken c 21
      val () = checkString "counter source: packedHexToken 21" ("b025d29f455bfb9e8159f", ph)
      val (rs, c) = draws (fn c => C.nextIntRange c (~9, 9)) 8 c
      val () = checkIntList "counter source: nextIntRange [~9, 9)" ([~5, 8, ~4, 2, ~6, ~8, 6, ~8], rs)
      val (lg, c) = C.nextLargeInt c (large "1267650600228229401496703205379")
      val () = checkString "counter source: nextLargeInt 2^100 + 3, then the next word"
                 ("1253707120637157856347254350317 20ffdc51e8606be9",
                  IntInf.toString lg ^ " " ^ hx (#1 (C.nextWord c)))
    in
      ()
    end

  fun drawTests () =
    let
      val () = section "nextBool, nextWord32"
      val (bs, _) = draws R.nextBool 32 (R.fromSeed 0w21)
      val () = checkString "nextBool seed 21" ("01110010011111000111000000111000",
                 String.implode (List.map (fn b => if b then #"1" else #"0") bs))
      val (ws, _) = draws R.nextWord32 3 (R.fromSeed 0w22)
      val () = checkString "nextWord32 seed 22" ("c80de0f9 ef9983fb 1398b51c",
                 String.concatWith " " (List.map (fn w => StringCvt.padLeft #"0" 8
                   (String.map Char.toLower (Word32.fmt StringCvt.HEX w))) ws))
      val () = checkString "nextBool takes one word"
                 (next R.nextWord (#2 (R.nextWord (R.fromSeed 0w21))),
                  next R.nextWord (#2 (R.nextBool (R.fromSeed 0w21))))

      val () = section "nextLargeInt"
      fun lg bound n = let val (xs, g) = draws (fn g => R.nextLargeInt g (large bound)) n (R.fromSeed 0w23)
                       in String.concatWith " " (List.map IntInf.toString xs) ^ " / " ^ next R.nextWord g end
      val () = checkString "bound 2^64"
                 ("16778118630780010966 11040593046049842679 308019456712964910 / ec76f7042092ba03",
                  lg "18446744073709551616" 3)
      val () = checkString "bound 2^64 + 1"
                 ("616038913425929821 16152897123357763405 3539285829924987240 / eff57fc83f2828bc",
                  lg "18446744073709551617" 3)
      val () = checkString "bound 2^100 + 3"
                 ("42333871779643902451609690244 1110018638087585144577853817072 243217870251584613277579592202 / eff57fc83f2828bc",
                  lg "1267650600228229401496703205379" 3)
      val () = checkString "bound 10^30"
                 ("21166935889821951225804845122 962934114674779017815685684053 662028433505542836882149889276 / 8fa284f1cb3c513e",
                  lg "1000000000000000000000000000000" 3)
      val () = checkString "bound 2^128"
                 ("309501660420336983852885761685472863735 5681956087707121236108682567343061507 258485658170680597346585710551667784950 / e30cf0f87130ed74",
                  lg "340282366920938463463374607431768211456" 3)
      val () = checkBool "below 2^64 it is nextInt" (true,
                 List.all (fn b =>
                   let val (a, g1) = R.nextInt (R.fromSeed 0w99) b
                       val (c, g2) = R.nextLargeInt (R.fromSeed 0w99) (Int.toLarge b)
                   in Int.toLarge a = c andalso R.eq (g1, g2) end)
                   [1, 2, 6, 1000, 1073741823, !maxInt])
      val () = checkString "bound 2^64 - 1 keeps the whole word"
                 (IntInf.toString (large "16778118630780010966"),
                  IntInf.toString (#1 (R.nextLargeInt (R.fromSeed 0w23) (large "18446744073709551615"))))
      (* bound 3 * 2^63: a third of the draws need the 65th bit *)
      val (many, _) = draws (fn g => R.nextLargeInt g (large "27670116110564327424")) 3000 (R.fromSeed 0w5)
      val () = checkBool "3000 draws below 3 * 2^63 are in range" (true,
                 List.all (fn x => x >= 0 andalso x < large "27670116110564327424") many)
      val over = List.length (List.filter (fn x => x >= large "18446744073709551616") many)
      val () = checkBool "about a third of them are 2^64 or more" (true, over > 900 andalso over < 1100)
      (* Many words: the values are compared modulo the prime 2^61 - 1.
         Bounds are built by shifting (IntInf.pow is slow on Poly/ML). *)
      val p61 : LargeInt.int = 2305843009213693951
      fun pow2 k = IntInf.<< (1, Word.fromInt k)
      fun lgMod bound n = let val (xs, g) = draws (fn g => R.nextLargeInt g bound) n (R.fromSeed 0w23)
                          in String.concatWith " " (List.map (fn x => IntInf.toString (x mod p61)) xs)
                             ^ " / " ^ next R.nextWord g end
      val () = checkString "bound 2^700 + 5 (11 words)"
                 ("1572832020049101030 107970029298107611 24725717660371618 / 777c6244396b9e67",
                  lgMod (pow2 700 + 5) 3)
      val () = checkString "bound 2^1000 (16 words)"
                 ("2048168989241999280 218974931880289126 464149319255790648 / 387a02a0382b97d2",
                  lgMod (pow2 1000) 3)
      val () = checkString "bound 3 * 2^1919 (31 words)"
                 ("601417321460467313 806953553671955979 890808701030195527 / a18701b1bb51072c",
                  lgMod (3 * pow2 1919) 3)
      val () = checkString "bound 2^100000"
                 ("381514331292704560 / 0a2aa9ce8b1f977f", lgMod (pow2 100000) 1)
      (* 3,125 words a draw. Not larger: IntInf.<< in Poly/ML 5.7.1 takes
         quadratic time, and 2^6400000 took over ten minutes there. *)
      val () = checkString "bound 2^200000 (3125 words)"
                 ("1684096750890153150 / f26cb851ee043ad2", lgMod (pow2 200000) 1)
      val hugeBound = pow2 200000 - pow2 199998 - 12345
      val (hv, hg) = R.nextLargeInt (R.fromSeed 0w23) hugeBound
      val () = checkString "bound 2^200000 - 2^199998 - 12345"
                 ("611710461256000456 200000 true 104966e7c218fd68",
                  String.concatWith " " [IntInf.toString (hv mod p61), Int.toString (IntInf.log2 hv + 1),
                    Bool.toString (hv >= 0 andalso hv < hugeBound), next R.nextWord hg])
      val () = checkBool "bound 0 and ~1 raise Domain" (true,
                 raisesDomain (fn () => R.nextLargeInt (R.fromSeed 0w1) 0)
                 andalso raisesDomain (fn () => R.nextLargeInt (R.fromSeed 0w1) ~1))

      val () = section "nextIntRange"
      val (xs, _) = draws (fn g => R.nextIntRange g (~5, 5)) 12 (R.fromSeed 0w24)
      val () = checkIntList "[~5, 5) seed 24" ([3, 0, 3, 0, 1, ~1, 3, 0, ~4, 1, 1, 3], xs)
      val (ys, _) = draws (fn g => R.nextIntRange g (~3, 4)) 3000 (R.fromSeed 0w8)
      val () = checkIntList "[~3, 4) reaches every value and no other"
                 ([~3, ~2, ~1, 0, 1, 2, 3],
                  List.filter (fn v => List.exists (fn y => y = v) ys) (List.tabulate (21, fn i => i - 10)))
      val () = checkInt "[minInt, minInt + 1)" (!minInt, #1 (R.nextIntRange (R.fromSeed 0w1) (!minInt, !minInt + 1)))
      val () = checkInt "[maxInt - 1, maxInt)" (!maxInt - 1, #1 (R.nextIntRange (R.fromSeed 0w1) (!maxInt - 1, !maxInt)))
      val (full, _) = draws (fn g => R.nextIntRange g (!minInt, !maxInt)) 2000 (R.fromSeed 0w6)
      val () = checkBool "[minInt, maxInt): no overflow, both signs, never maxInt" (true,
                 List.exists (fn x => x < 0) full andalso List.exists (fn x => x > 0) full
                 andalso List.all (fn x => x < !maxInt) full)
      val () = checkBool "[0, n) is nextInt n" (true,
                 #1 (R.nextIntRange (R.fromSeed 0w77) (0, 1000)) = #1 (R.nextInt (R.fromSeed 0w77) 1000))
      val () = checkBool "empty and reversed ranges raise Domain" (true,
                 raisesDomain (fn () => R.nextIntRange (R.fromSeed 0w1) (3, 3))
                 andalso raisesDomain (fn () => R.nextIntRange (R.fromSeed 0w1) (4, 3))
                 andalso raisesDomain (fn () => R.nextIntRange (R.fromSeed 0w1) (!maxInt, !minInt)))

      val () = section "choose, shuffle, sample"
      val v = Vector.fromList (String.explode "abcdefg")
      val (cs, _) = draws (fn g => R.choose g v) 10 (R.fromSeed 0w27)
      val () = checkString "choose seed 27" ("gcefadedfe", String.implode cs)
      val () = checkBool "choose from an empty vector raises Domain" (true,
                 raisesDomain (fn () => R.choose (R.fromSeed 0w1) (Vector.fromList ([] : int list))))
      val ten = List.tabulate (10, fn i => i)
      val (sh, g) = R.shuffle (R.fromSeed 0w25) ten
      val () = checkIntList "shuffle seed 25" ([1, 0, 8, 6, 4, 7, 5, 9, 2, 3], sh)
      val () = checkString "shuffle of 10 takes 9 words" ("b44f0fcde571fedd", next R.nextWord g)
      val () = checkIntList "shuffle []" ([], #1 (R.shuffle (R.fromSeed 0w1) []))
      val () = checkIntList "shuffle [x]" ([7], #1 (R.shuffle (R.fromSeed 0w1) [7]))
      val () = checkString "shuffle [x] takes no word"
                 (next R.nextWord (R.fromSeed 0w1), next R.nextWord (#2 (R.shuffle (R.fromSeed 0w1) [7])))
      val () = checkStringList "shuffle is polymorphic" (["c", "a", "b"],
                 #1 (R.shuffle (R.fromSeed 0w4) ["a", "b", "c"]))
      (* every one of the 6 orders of 3 elements turns up *)
      val orders = List.tabulate (400, fn i =>
                     String.implode (#1 (R.shuffle (R.fromSeed (Word64.fromInt i)) [#"x", #"y", #"z"])))
      val () = checkIntList "all 6 orders of 3 elements occur in 400 shuffles, each 40 to 100 times"
                 ([1, 1, 1, 1, 1, 1],
                  List.map (fn p => let val c = List.length (List.filter (fn q => q = p) orders)
                                    in if c >= 40 andalso c <= 100 then 1 else 0 end)
                    ["xyz", "xzy", "yxz", "yzx", "zxy", "zyx"])
      val n = 100000
      val (big, g) = R.shuffle (R.fromSeed 0w28) (List.tabulate (n, fn i => i))
      val seen = Array.array (n, 0)
      val () = List.app (fn x => Array.update (seen, x, Array.sub (seen, x) + 1)) big
      val () = checkBool "shuffle of 100000 is a permutation" (true,
                 List.length big = n andalso Array.all (fn c => c = 1) seen)
      val (_, sum) = List.foldl (fn (x, (i, acc)) =>
                       (i + 1, (acc + (Int.toLarge i * Int.toLarge x) mod 1000003) mod 1000003)) (0, 0 : LargeInt.int) big
      val () = checkString "shuffle of 100000, seed 28"
                 ("29539 97145 62796 190290 fede04940050db74",
                  String.concatWith " " [Int.toString (List.nth (big, 0)), Int.toString (List.nth (big, 1)),
                    Int.toString (List.last big), IntInf.toString sum, next R.nextWord g])

      val (sm, g) = R.sample (R.fromSeed 0w26) 4 ten
      val () = checkIntList "sample 4 of 10, seed 26" ([4, 1, 2, 6], sm)
      val () = checkString "sample 4 takes 4 words" ("f4af843eacb4c306", next R.nextWord g)
      val () = checkIntList "sample 0" ([], #1 (R.sample (R.fromSeed 0w1) 0 ten))
      val (all, _) = R.sample (R.fromSeed 0w3) 10 ten
      val () = checkBool "sample n of n is a permutation" (true,
                 List.all (fn v => List.exists (fn x => x = v) all) ten andalso List.length all = 10)
      val () = checkBool "sample ~1 and n + 1 raise Domain" (true,
                 raisesDomain (fn () => R.sample (R.fromSeed 0w1) ~1 ten)
                 andalso raisesDomain (fn () => R.sample (R.fromSeed 0w1) 11 ten)
                 andalso raisesDomain (fn () => R.sample (R.fromSeed 0w1) 1 ([] : int list)))
      val (half, _) = R.sample (R.fromSeed 0w29) 50000 (List.tabulate (n, fn i => i))
      val seen = Array.array (n, 0)
      val () = List.app (fn x => Array.update (seen, x, Array.sub (seen, x) + 1)) half
      val () = checkBool "sample 50000 of 100000 has no repeats" (true,
                 List.length half = 50000 andalso Array.all (fn c => c <= 1) seen)
      val () = checkString "sample 50000 of 100000, seed 29" ("90000 89372 433436",
                 String.concatWith " " [Int.toString (hd half), Int.toString (List.last half),
                   IntInf.toString (List.foldl (fn (x, a) => (a + Int.toLarge x) mod 1000003) 0 half)])
    in
      ()
    end

  fun tokenTests () =
    let
      val () = section "alphabets"
      fun distinct s =
        let val cs = String.explode s
        in List.all (fn c => List.length (List.filter (fn d => d = c) cs) = 1) cs end
      val () = checkIntList "sizes" ([16, 10, 62, 64, 32],
                 List.map String.size [R.hexLower, R.digits, R.base62, R.base64url, R.crockford32])
      val () = checkBool "no repeated characters" (true,
                 List.all distinct [R.hexLower, R.digits, R.base62, R.base64url, R.crockford32])
      val () = checkBool "crockford32 leaves out I L O U" (true,
                 List.all (fn c => not (Char.contains R.crockford32 c)) (String.explode "ILOUilou"))
      val () = checkBool "base64url is URL-safe" (true,
                 List.all (fn c => Char.isAlphaNum c orelse c = #"-" orelse c = #"_") (String.explode R.base64url))

      val () = section "tokenLength, tokenBits, numericCode"
      val bitsList = [1, 4, 5, 64, 128, 256, 1000, 4096]
      fun lens a = List.map (R.tokenLength a) bitsList
      val () = checkIntList "hexLower" ([1, 1, 2, 16, 32, 64, 250, 1024], lens R.hexLower)
      val () = checkIntList "digits" ([1, 2, 2, 20, 39, 78, 302, 1234], lens R.digits)
      val () = checkIntList "base62" ([1, 1, 1, 11, 22, 43, 168, 688], lens R.base62)
      val () = checkIntList "base64url" ([1, 1, 1, 11, 22, 43, 167, 683], lens R.base64url)
      val () = checkIntList "crockford32" ([1, 1, 1, 13, 26, 52, 200, 820], lens R.crockford32)
      val () = checkIntList "3 characters" ([1, 2, 2, 12, 2585], List.map (R.tokenLength "abc") [1, 2, 3, 19, 4096])
      val () = checkIntList "255 characters" ([2, 3, 126],
                 List.map (R.tokenLength (CharVector.tabulate (255, Char.chr))) [8, 16, 1000])
      val () = checkIntList "no bits, no characters" ([0, 0, 0],
                 List.map (R.tokenLength "ab") [0, ~1, !minInt])
      (* the definition, checked directly for small cases *)
      val () = checkBool "least n with size^n >= 2^bits, sizes 2 to 70, bits 1 to 40" (true,
                 List.all (fn m =>
                   List.all (fn b =>
                     let val n = R.tokenLength (CharVector.tabulate (m, Char.chr)) b
                         val t = IntInf.pow (2, b)
                     in IntInf.pow (Int.toLarge m, n) >= t andalso IntInf.pow (Int.toLarge m, n - 1) < t end)
                     (List.tabulate (40, fn i => i + 1)))
                   (List.tabulate (69, fn i => i + 2)))
      val () = checkBool "Domain: alphabet under 2 characters, bits over 4096" (true,
                 raisesDomain (fn () => R.tokenLength "" 8)
                 andalso raisesDomain (fn () => R.tokenLength "a" 8)
                 andalso raisesDomain (fn () => R.tokenLength "a" 0)
                 andalso raisesDomain (fn () => R.tokenLength "ab" 4097)
                 andalso raisesDomain (fn () => R.tokenLength "ab" (!maxInt))
                 andalso raisesDomain (fn () => R.tokenBits (R.fromSeed 0w1) "a" 8))
      val () = checkString "tokenBits base62 128, seed 30" ("2kMnuiQdKYyQKXWjuviTNf",
                 #1 (R.tokenBits (R.fromSeed 0w30) R.base62 128))
      val () = checkString "tokenBits crockford32 80, seed 30" ("EWRK2RWQG2MATKYZ",
                 #1 (R.tokenBits (R.fromSeed 0w30) R.crockford32 80))
      val () = checkString "tokenBits 0" ("", #1 (R.tokenBits (R.fromSeed 0w30) R.base62 0))
      val () = checkString "numericCode 6, seed 31" ("003397", #1 (R.numericCode (R.fromSeed 0w31) 6))
      val () = checkString "numericCode 0" ("", #1 (R.numericCode (R.fromSeed 0w31) 0))
      val () = checkBool "numericCode ~1 raises Domain" (true,
                 raisesDomain (fn () => R.numericCode (R.fromSeed 0w31) ~1))
      val (t100k, g) = R.token (R.fromSeed 0w34) R.base64url 100000
      val () = checkString "token base64url 100000, seed 34"
                 ("76a2794918d8cfec52c57ba850a2da9034937fd6de9cae0f168dd17a11d37489 67caacd1944d0985",
                  sha t100k ^ " " ^ next R.nextWord g)

      val () = section "packedBytes, packedHexToken"
      val (pb, g) = R.packedBytes (R.fromSeed 0w0) 20
      val () = checkString "packedBytes 20, seed 0: the reference words, high byte first"
                 ("e220a8397b1dcdaf6e789e6aa1b965f406c45d18", hex pb)
      val () = checkString "20 bytes take 3 words" ("f88bb8a8724c81ec", next R.nextWord g)
      val (ph, g) = R.packedHexToken (R.fromSeed 0w0) 20
      val () = checkString "packedHexToken 20, seed 0" ("e220a8397b1dcdaf6e78", ph)
      val () = checkString "20 digits take 2 words" ("06c45d188009454f", next R.nextWord g)
      val () = checkBool "lengths 0 to 40: sizes, words used, hex of packedBytes" (true,
                 List.all (fn n =>
                   let
                     val g0 = R.fromSeed 0w1234
                     val (b, gb) = R.packedBytes g0 n
                     val (h, gh) = R.packedHexToken g0 n
                     val (b2, gb2) = R.packedBytes g0 ((n + 1) div 2)
                   in
                     String.size b = n andalso String.size h = n
                     andalso R.eq (gb, R.advance g0 (Int.toLarge ((n + 7) div 8)))
                     andalso R.eq (gh, R.advance g0 (Int.toLarge ((n + 15) div 16)))
                     andalso h = String.substring (hex b2, 0, n) andalso R.eq (gh, gb2)
                   end)
                   (List.tabulate (41, fn i => i)))
      val () = checkBool "~1 raises Domain" (true,
                 raisesDomain (fn () => R.packedBytes (R.fromSeed 0w1) ~1)
                 andalso raisesDomain (fn () => R.packedHexToken (R.fromSeed 0w1) ~1))
      val (p100k, g) = R.packedBytes (R.fromSeed 0w32) 100000
      val () = checkString "packedBytes 100000, seed 32"
                 ("d867acd3e818c25da941da42711b4bc5265fe9702234e47db4973bef56386640 462db77c46c277d8",
                  sha p100k ^ " " ^ next R.nextWord g)
      val (h100k, g) = R.packedHexToken (R.fromSeed 0w33) 100001
      val () = checkString "packedHexToken 100001, seed 33"
                 ("1a70588763b86c651f2d3d89ee637a138f7999c4e38e13c3c2855aed5a84216a 9cadc567a0097ae7",
                  sha h100k ^ " " ^ next R.nextWord g)
    in
      ()
    end

  fun stateTests () =
    let
      val () = section "toSeed, eq, advance"
      val (_, g) = draws R.nextWord 17 (R.fromSeed 0w4242)
      val () = checkString "fromSeed (toSeed g) continues mid-stream"
                 (next R.nextWord g, next R.nextWord (R.fromSeed (R.toSeed g)))
      val () = checkString "toSeed (fromSeed s)" ("00000000deadbeef", hx (R.toSeed (R.fromSeed 0wxDEADBEEF)))
      val () = checkBool "eq" (true, R.eq (g, R.fromSeed (R.toSeed g)) andalso not (R.eq (g, R.fromSeed 0w4242)))
      val g0 = R.fromSeed 0w4242
      val () = checkBool "advance 17 is 17 steps" (true, R.eq (g, R.advance g0 17))
      val () = checkBool "advance 0, ~17, 2^64, 2^64 + 17, ~(2^64) - 17" (true,
                 R.eq (g0, R.advance g0 0) andalso R.eq (g0, R.advance g ~17)
                 andalso R.eq (g0, R.advance g0 (large "18446744073709551616"))
                 andalso R.eq (g, R.advance g0 (large "18446744073709551633"))
                 andalso R.eq (g0, R.advance g (large "~18446744073709551633")))
      val (_, g1000) = draws R.nextWord 1000 g0
      val () = checkBool "advance 1000, and back by 999" (true,
                 R.eq (g1000, R.advance g0 1000) andalso R.eq (#2 (R.nextWord g0), R.advance g1000 ~999))

      val () = section "fromString"
      fun fs s = hx (R.toSeed (R.fromString s))
      val () = checkString "empty" ("e220a8397b1dcdaf", fs "")
      val () = checkString "a" ("5e025f9ade9eaf3e", fs "a")
      val () = checkString "a NUL" ("ede5342098bcf0d6", fs "a\000")
      val () = checkString "abcdefgh" ("804d4bcf99e046d6", fs "abcdefgh")
      val () = checkString "abcdefghi" ("cbe0b0512e86ab3b", fs "abcdefghi")
      val () = checkString "user-fixtures" ("b47aac133287a9ce", fs "user-fixtures")
      val () = checkString "shard/17" ("2f6ab57c10a8d304", fs "shard/17")
      val () = checkString "bytes 0 to 255" ("3ab5fe7b9384b173", fs (CharVector.tabulate (256, Char.chr)))
      val () = checkString "100000 bytes" ("436809cd59bdc244", fs (data (100000, 31, 7)))
      val names = List.tabulate (2000, fn i => fs ("stream-" ^ Int.toString i))
      val tbl = Array.array (4096, [] : string list)
      fun slot s = valOf (StringCvt.scanString (Int.scan StringCvt.HEX) (String.substring (s, 0, 3)))
      val dup = List.exists (fn s =>
                  let val i = slot s val l = Array.sub (tbl, i)
                  in Array.update (tbl, i, s :: l); List.exists (fn t => t = s) l end) names
      val () = checkBool "2000 names give 2000 seeds" (false, dup)
    in
      ()
    end

  fun splittableTests () =
    let
      val () = section "SplittableRandom"
      fun words g = String.concatWith " " (List.map hx (#1 (draws S.nextWord 3 g)))
      val () = checkString "fromSeed 0 gives the reference words"
                 ("e220a8397b1dcdaf 6e789e6aa1b965f4 06c45d188009454f", words (S.fromSeed 0w0))
      val () = checkBool "fromSeed streams equal Random's for 500 seeds" (true,
                 List.all (fn i =>
                   let val s = Word64.fromInt i * 0wx9E3779B97F4A7C15
                   in #1 (draws S.nextWord 20 (S.fromSeed s)) = #1 (draws R.nextWord 20 (R.fromSeed s)) end)
                   (List.tabulate (500, fn i => i)))
      val () = checkBool "the draw layer equals Random's" (true,
                 #1 (S.hexToken (S.fromSeed 0w42) 16) = "532426d45efe67c2"
                 andalso #1 (S.shuffle (S.fromSeed 0w25) (List.tabulate (10, fn i => i))) = [1, 0, 8, 6, 4, 7, 5, 9, 2, 3]
                 andalso #1 (S.nextInt (S.fromSeed 0wx64B7F4BAC4D723AF) 6) = 5)
      val () = checkString "fromInt ~1" ("e4d971771b652c20", next S.nextWord (S.fromInt ~1))
      val () = checkString "fromString" ("b47aac133287a9ce 9e3779b97f4a7c15",
                 let val (s, g) = S.toWords (S.fromString "user-fixtures") in hx s ^ " " ^ hx g end)
      fun show g = let val (s, gm) = S.toWords g in hx s ^ " " ^ hx gm end

      val () = section "split"
      val (p, c) = S.split (S.fromSeed 0w999)
      val () = checkString "parent after split, seed 999" ("3c6ef372fe94fc11 9e3779b97f4a7c15", show p)
      val () = checkString "child" ("68925370be18119c f7cabb4a2d31eb6d", show c)
      val () = checkString "parent's next word" ("c4b8462a5ccbbbb6", next S.nextWord p)
      val () = checkString "child's first words" ("59383e152abee6e5 2b82f0d1fddf2912",
                 String.concatWith " " (List.map hx (#1 (draws S.nextWord 2 c))))
      val (_, c1) = draws S.nextWord 2 c
      val (c1', gc) = S.split c1
      val () = checkString "grandchild" ("b8cff6f982593b18 3c3b483127980a2f 42c4b8e3beb7ded2",
                 show gc ^ " " ^ next S.nextWord gc)
      val () = checkBool "a split parent keeps its gamma" (true, #2 (S.toWords c1') = #2 (S.toWords c))
      (* seeds whose raw gamma has too few bit transitions and is flipped *)
      val (_, f11) = S.split (S.fromSeed 0w11)
      val () = checkString "weak gamma is flipped, seed 11" ("af54364a7b5ecaad 3f72486d15c1aab1",
                 hx (#2 (S.toWords f11)) ^ " " ^ next S.nextWord f11)
      val (_, f14) = S.split (S.fromSeed 0w14)
      val () = checkString "weak gamma is flipped, seed 14" ("954cf2abcba2a933 b0420fcd14de07fc",
                 hx (#2 (S.toWords f14)) ^ " " ^ next S.nextWord f14)
      fun transitions w =
        let val x = Word64.xorb (w, Word64.>> (w, 0w1))
            fun go (i, n) = if i = 0w64 then n
                            else go (i + 0w1, if Word64.andb (Word64.>> (x, i), 0w1) = 0w1 then n + 1 else n)
        in go (0w0, 0) end
      val kids = List.tabulate (3000, fn i => #2 (S.split (S.fromSeed (Word64.fromInt i))))
      val () = checkBool "3000 children: gamma odd" (true,
                 List.all (fn k => Word64.andb (#2 (S.toWords k), 0w1) = 0w1) kids)
      (* flipping turns t transitions below 24 into at least 63 - 23 - 1 *)
      val () = checkBool "3000 children: gamma has at least 24 bit transitions" (true,
                 List.all (fn k => transitions (#2 (S.toWords k)) >= 24) kids)
      val () = checkBool "3000 children: not the golden gamma, and at least 2990 distinct gammas" (true,
                 List.all (fn k => #2 (S.toWords k) <> 0wx9E3779B97F4A7C15) kids
                 andalso
                 let
                   val tbl = Array.array (4096, [] : Word64.word list)
                   val n = List.foldl (fn (k, n) =>
                             let val gm = #2 (S.toWords k)
                                 val i = Word64.toInt (Word64.>> (gm, 0w52))
                                 val l = Array.sub (tbl, i)
                             in if List.exists (fn x => x = gm) l then n
                                else (Array.update (tbl, i, gm :: l); n + 1) end) 0 kids
                 in n >= 2990 end)
      (* parent and child share no word among their first 300, for 100 seeds *)
      val () = checkBool "parent and child streams do not overlap (100 seeds, 300 words each)" (true,
                 List.all (fn i =>
                   let
                     val (p, c) = S.split (S.fromSeed (Word64.fromInt (i * 104729)))
                     val pw = #1 (draws S.nextWord 300 p)
                     val cw = Vector.fromList (#1 (draws S.nextWord 300 c))
                   in
                     List.all (fn w => not (Vector.exists (fn x => x = w) cw)) pw
                   end)
                   (List.tabulate (100, fn i => i)))
      val () = checkBool "split is reproducible" (true,
                 let val (p2, c2) = S.split (S.fromSeed 0w999) in S.eq (p, p2) andalso S.eq (c, c2) end)

      val () = section "splits, toWords, fromWords, advance"
      val (_, g5) = draws S.nextWord 5 (S.fromSeed 0w1234)
      val (cs, g') = S.splits g5 3
      val () = checkString "splits 3 after 5 words, seed 1234"
                 ("23de406bc87a0a84 95af2bd5415934c3 488225898e319769 / 49176295acb013b7",
                  String.concatWith " " (List.map (next S.nextWord) cs) ^ " / " ^ next S.nextWord g')
      val () = checkBool "splits 0" (true,
                 let val (l, g) = S.splits g5 0 in List.null l andalso S.eq (g, g5) end)
      val () = checkBool "splits ~1 raises Domain" (true, raisesDomain (fn () => S.splits g5 ~1))
      val (many, _) = S.splits (S.fromSeed 0w1) 100000
      val () = checkInt "splits 100000" (100000, List.length many)
      val cu = S.fromWords (0w77, 0wx1234567890ABCDEF)
      val () = checkString "custom gamma" ("fdc3a7c17f230a5f 037f874591677d19",
                 String.concatWith " " (List.map hx (#1 (draws S.nextWord 2 cu))))
      val () = checkString "fromWords forces the gamma odd" ("000000000000004d 1234567890abcdf1",
                 show (S.fromWords (0w77, 0wx1234567890ABCDF0)))
      val (_, mid) = draws S.nextWord 9 (hd cs)
      val () = checkBool "fromWords (toWords g) mid-stream" (true,
                 S.eq (mid, S.fromWords (S.toWords mid))
                 andalso next S.nextWord mid = next S.nextWord (S.fromWords (S.toWords mid)))
      val () = checkBool "eq tells seed and gamma apart" (true,
                 not (S.eq (S.fromWords (0w1, 0w3), S.fromWords (0w1, 0w5)))
                 andalso not (S.eq (S.fromWords (0w1, 0w3), S.fromWords (0w2, 0w3)))
                 andalso S.eq (S.fromWords (0w1, 0w3), S.fromWords (0w1, 0w2)))
      val () = checkBool "advance with a custom gamma: 9, ~9, 2^64 + 9" (true,
                 S.eq (mid, S.advance (hd cs) 9) andalso S.eq (hd cs, S.advance mid ~9)
                 andalso S.eq (mid, S.advance (hd cs) (large "18446744073709551625")))
    in
      ()
    end

  fun drbgTests () =
    let
      (* FIPS 180-4 example messages ("abc", one million "a") and the empty
         message; the rest are made-up inputs across the padding boundaries. *)
      val () = section "SHA-256"
      val () = checkString "empty" ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", sha "")
      val () = checkString "abc" ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", sha "abc")
      val () = checkString "one million a"
                 ("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
                  sha (CharVector.tabulate (1000000, fn _ => #"a")))
      val () = checkStringList "lengths 1, 55, 56, 63, 64, 65, 119, 120, 1000"
                 (["084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5",
                   "e7313d333c272e639f790978283f9eb392e843d0f29b7016828bb1daa4aac70b",
                   "4324d65f3c103567f5589c710bc08f8523f929a9272e3af36fc968e52abc6c27",
                   "81c80242132f230c3bd41b3e63bbcff16107339549214a99614ff26664625055",
                   "39e3d7b6b5d075d37d053ad89b24b41bef4f3c29760c84447cab3f3be1882241",
                   "aacca6ff74fdbb296d165a45cecfa04e5127bc008770fbbdd48006f2d2fae95e",
                   "9ce7368e4daf32341631b492e80359dc9f594b48453cd0dd5bf0b19279cc177e",
                   "7836b787757e95e58b3ca5aec90b1b004e8deba1e50e9675af9cabf1a13a04b5",
                   "1e9bc38cbf860b9ec31918b065f9b52476c549a782e0e7990bed8ce3868d2371"],
                  List.map (fn n => sha (data (n, 7, 3))) [1, 55, 56, 63, 64, 65, 119, 120, 1000])

      (* RFC 4231 test cases 1 and 2, then made-up keys and data. *)
      val () = section "HMAC-SHA-256"
      fun hm (k, d) = hex (D.hmacSha256 {key = k, data = d})
      val () = checkString "RFC 4231 case 1"
                 ("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                  hm (CharVector.tabulate (20, fn _ => #"\011"), "Hi There"))
      val () = checkString "RFC 4231 case 2"
                 ("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                  hm ("Jefe", "what do ya want for nothing?"))
      val () = checkStringList "key and data lengths (0,0) (1,1) (32,32) (64,10) (65,10) (200,300)"
                 (["b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
                   "6c34e84f57d4a9940c962b152acfbd28fb6f78f2090ca1dce041c36a07cd57ee",
                   "d52db90298176921abc85e18e20d070f5ad40b2b3b8f7cba81afb0ac9781489a",
                   "c441e88cca4676ec0c9c5691899db71b2e25b429415b9b383598272875ce0b2d",
                   "c0f2298a296bfda95bb48c83b79691c8f1547ac894541990264c6bf0deb08bf1",
                   "9082df622b9a16f029564192334e2ed61bfc24149ff91f1e6ec06b5b7ae69cdd"],
                  List.map (fn (kl, dl) => hm (data (kl, 5, 1), data (dl, 11, 2)))
                    [(0, 0), (1, 1), (32, 32), (64, 10), (65, 10), (200, 300)])

      val () = section "HMAC_DRBG SHA-256"
      (* NIST CAVP DRBG test vectors (drbgtestvectors, no reseed,
         HMAC_DRBG.rsp), [SHA-256], 256-bit entropy, 128-bit nonce, no
         personalization, no additional input, COUNT = 0: instantiate,
         generate 1024 bits twice, and the second output is the answer. *)
      val cavp = D.instantiate
                   {entropy = unhex "ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488",
                    nonce = unhex "659ba96c601dc69fc902940805ec0ca8", personalization = ""}
      val (_, cavp1) = D.generate cavp 128
      val (out, cavp2) = D.generate cavp1 128
      val () = checkString "CAVP no-reseed vector, COUNT 0"
                 ("e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89"
                  ^ "d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc1"
                  ^ "07694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668"
                  ^ "961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8", hex out)
      val () = checkString "reseed counter after two requests" ("3", IntInf.toString (D.reseedCounter cavp2))

      val ent = data (32, 13, 1) and nonce = data (16, 17, 2) and pers = data (20, 19, 3)
      val d0 = D.instantiate {entropy = ent, nonce = nonce, personalization = pers}
      val (o1, d1) = D.generate d0 40
      val () = checkString "generate 40 (more than one block)"
                 ("420b57da5abd0cbc65d99b2db1f9e692c8d2cd1a110465b5177266449edf4cd24ab583d20a8464f3", hex o1)
      val (o2, d2) = D.generate d1 0
      val () = checkString "generate 0" ("", o2)
      val (o3, d3) = D.generate d2 33
      val () = checkString "generate 33 (the empty request still advanced the state)"
                 ("7366c7042b8e5499f1cace3d00944f978cfe672ced763746a716f4f8f3ed2bab08", hex o3)
      val (o4, d4) = D.generateWith d3 {additional = data (25, 23, 4)} 48
      val () = checkString "generateWith additional input"
                 ("5df951ba0fc2bd18b7836583ed1a42d466ee9d74722c4ad7647948c04d170498ac2ff1ff18f5a79b6795aee2d111814f",
                  hex o4)
      val () = checkString "counter before reseed" ("5", IntInf.toString (D.reseedCounter d4))
      val d5 = D.reseed d4 {entropy = data (40, 29, 5), additional = data (7, 31, 6)}
      val () = checkString "counter after reseed" ("1", IntInf.toString (D.reseedCounter d5))
      val (o5, d6) = D.generate d5 32
      val () = checkString "generate after reseed"
                 ("19644a037544abe816d10005207d30991cba8f187610b163f99d7d2adf09a4ef", hex o5)
      val (w1, d7) = D.nextWord d6
      val (w2, _) = D.nextWord d7
      val () = checkString "nextWord" ("d05283eed485118f 4474200ca0038d3e", hx w1 ^ " " ^ hx w2)
      val () = checkBool "nextWord is generate 8, big-endian" (true,
                 hex (#1 (D.generate d6 8)) = hx w1)
      (* additional input goes into the update before the output and into
         the update after it: each is seen separately here *)
      val (plainOut, plainNext) = D.generate d6 24
      val (addOut, addNext) = D.generateWith d6 {additional = "x"} 24
      val (addOut2, addNext2) = D.generateWith d6 {additional = "y"} 24
      val () = checkBool "additional input changes the output" (true,
                 addOut <> plainOut andalso addOut <> addOut2 andalso String.size addOut = 24)
      val () = checkBool "additional input changes the state that follows" (true,
                 let val a = #1 (D.generate plainNext 16) and b = #1 (D.generate addNext 16)
                     val c = #1 (D.generate addNext2 16)
                 in a <> b andalso b <> c andalso a <> c end)
      val () = checkString "generateWith \"x\" 24, then generate 16"
                 ("6d5e55f7ed70a438f37b6c30783aba74d655cc0f4c16d7a1 4da98237f74bc57bdcaaee0db1b6b1d5", hex addOut ^ " " ^ hex (#1 (D.generate addNext 16)))
      val () = checkBool "threaded states give different bytes, and generate 0 moves the state" (true,
                 let val (a, e1) = D.generate d0 16
                     val (b, _) = D.generate e1 16
                     val (_, z1) = D.generate d0 0
                 in a <> b andalso #1 (D.generate z1 16) <> a
                    andalso D.reseedCounter z1 = 2 end)
      val () = checkBool "the state is a value: replay gives the same bytes" (true,
                 #1 (D.generate d0 40) = o1)
      val () = checkBool "one byte of entropy, nonce or personalization changes the output" (true,
                 let fun first e n p = #1 (D.generate (D.instantiate {entropy = e, nonce = n, personalization = p}) 32)
                     val base = first ent nonce pers
                 in base <> first (data (32, 13, 2)) nonce pers
                    andalso base <> first ent (data (16, 17, 3)) pers
                    andalso base <> first ent nonce (data (20, 19, 4)) end)

      val big0 = D.instantiate {entropy = ent, nonce = nonce, personalization = ""}
      val (bigOut, big1) = D.generate big0 65536
      val () = checkString "generate 65536, then nextWord"
                 ("437b3d2e2956aa84d664ea2fe94133fb17f113e7e9781dbefbc2cdf060f47981 4a773a556a7ab557",
                  sha bigOut ^ " " ^ hx (#1 (D.nextWord big1)))

      val () = section "HMAC_DRBG limits"
      val () = checkBool "entropy under 32 bytes raises Domain" (true,
                 raisesDomain (fn () => D.instantiate {entropy = data (31, 1, 1), nonce = nonce, personalization = pers})
                 andalso raisesDomain (fn () => D.instantiate {entropy = "", nonce = "", personalization = ""})
                 andalso raisesDomain (fn () => D.reseed d0 {entropy = data (31, 1, 1), additional = ""}))
      (* SP 800-90A 8.6.7: a 16-byte nonce, or 16 more bytes of entropy *)
      fun inst (e, n) = D.instantiate {entropy = data (e, 13, 1), nonce = data (n, 17, 2), personalization = pers}
      val () = checkBool "entropy + nonce under 48 bytes raises Domain" (true,
                 raisesDomain (fn () => D.instantiate {entropy = ent, nonce = "", personalization = ""})
                 andalso raisesDomain (fn () => inst (32, 0))
                 andalso raisesDomain (fn () => inst (32, 15))
                 andalso raisesDomain (fn () => inst (40, 7))
                 andalso raisesDomain (fn () => inst (47, 0))
                 andalso raisesDomain (fn () => inst (31, 17))
                 andalso raisesDomain (fn () => inst (0, 48))
                 andalso raisesDomain (fn () => inst (16, 100000)))
      val () = checkBool "the smallest allowed seeds are accepted" (true,
                 List.all (fn (e, n) => D.reseedCounter (inst (e, n)) = 1)
                   [(32, 16), (40, 8), (47, 1), (48, 0), (32, 100000), (100000, 0)])
      val () = checkString "48 bytes of entropy and no nonce"
                 ("075892d263913a184ce8971081a6e2a82130c0219f8e5894abd2c01ccd1a8004",
                  hex (#1 (D.generate (D.instantiate {entropy = data (48, 13, 1), nonce = "", personalization = ""}) 32)))
      val () = checkBool "generate ~1 and 65537 raise Domain" (true,
                 raisesDomain (fn () => D.generate d0 ~1) andalso raisesDomain (fn () => D.generate d0 65537)
                 andalso raisesDomain (fn () => D.generate d0 (!maxInt))
                 andalso raisesDomain (fn () => D.generate d0 (!minInt)))
      val () = checkString "default reseed interval is 2^48" ("281474976710656",
                 IntInf.toString (D.reseedInterval d0))
      val () = checkBool "withReseedInterval 0 and 2^48 + 1 raise Domain" (true,
                 raisesDomain (fn () => D.withReseedInterval d0 0)
                 andalso raisesDomain (fn () => D.withReseedInterval d0 (large "281474976710657")))
      fun reseedRequired th = (ignore (th ()); false) handle D.ReseedRequired => true | _ => false
      val s0 = D.withReseedInterval d0 3
      val (a1, s1) = D.generate s0 40
      val (_, s2) = D.generate s1 0
      val (_, s3) = D.generate s2 33
      val () = checkBool "a shorter interval does not change the output" (true, a1 = o1)
      val () = checkBool "the request after the interval raises ReseedRequired" (true,
                 reseedRequired (fn () => D.generate s3 1)
                 andalso reseedRequired (fn () => D.nextWord s3)
                 andalso reseedRequired (fn () => SR.hexToken s3 4)
                 andalso not (reseedRequired (fn () => D.generate s2 1)))
      val s4 = D.reseed s3 {entropy = data (40, 29, 5), additional = ""}
      val () = checkBool "reseed allows requests again and keeps the interval" (true,
                 String.size (#1 (D.generate s4 16)) = 16 andalso D.reseedInterval s4 = 3)

      val () = section "SecureRandom"
      val g0 = D.instantiate {entropy = ent, nonce = nonce, personalization = ""}
      val (t1, g1) = SR.hexToken g0 32
      val () = checkString "hexToken 32" ("06b1d5fdfd0f1d28d96b5dcc56591635", t1)
      val (t2, g2) = SR.tokenBits g1 SR.base64url 256
      val () = checkString "tokenBits base64url 256" ("Jjo1_oRJVZJqEQo8hmsfJtS5nYvnci8XYPyFYwLrrQm", t2)
      val (t3, g3) = SR.packedHexToken g2 64
      val () = checkString "packedHexToken 64"
                 ("39a8ab6eb985b5d447947a69f0fc41e1b2d86d6ebb9d9bf1c734fc490d0a125b", t3)
      val (t4, g4) = SR.packedBytes g3 33
      val () = checkString "packedBytes 33"
                 ("8a0bb490cf4ece6da9e62a462c6451d79fd49fc601566ccac3bc7692b4b6bd28dc", hex t4)
      val (xs, g5) = draws (fn g => SR.nextInt g 6) 12 g4
      val () = checkIntList "nextInt 6" ([2, 4, 0, 2, 2, 4, 3, 1, 1, 0, 4, 0], xs)
      val (sh, g6) = SR.shuffle g5 (List.tabulate (8, fn i => i))
      val () = checkIntList "shuffle" ([0, 5, 4, 6, 7, 1, 2, 3], sh)
      val () = checkString "numericCode 6" ("417964", #1 (SR.numericCode g6 6))
      val () = checkString "token base62 2000"
                 ("a5fbeb523de614e79d16238751e26816c92cf52ec22c908063a913716295cb20",
                  sha (#1 (SR.token g0 SR.base62 2000)))
      val () = checkString "each draw is one request" ("33",
                 IntInf.toString (D.reseedCounter g1))
      val (p100k, gp) = SR.packedBytes g0 100000
      val () = checkString "packedBytes 100000 (12500 requests), then nextWord"
                 ("b70fdd555ac6ee88d8a2193ce401d4f19736b4f3773279098cffb0b8c4bb9778 0c068168d80caadf",
                  sha p100k ^ " " ^ hx (#1 (D.nextWord gp)))
      val () = checkString "reseed counter after them" ("12501", IntInf.toString (D.reseedCounter gp))
    in
      ()
    end

  fun run () =
    ( pinned ()
    ; functorAgrees ()
    ; drawTests ()
    ; tokenTests ()
    ; stateTests ()
    ; splittableTests ()
    ; drbgTests () )
end
