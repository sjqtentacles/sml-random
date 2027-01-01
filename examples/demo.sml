(* demo.sml - a deterministic, splittable SplitMix64 generator, its draw and
   token helpers, SplittableRandom and the HMAC_DRBG-backed SecureRandom. Every generator
   is created from a FIXED seed, and the state is immutable, so the streams are
   reproducible across runs and (all arithmetic being masked Word64) across
   compilers. Output is raw words in hex, integer draws, and string tokens --
   no reals are printed. *)

structure R = Random

fun hx w = StringCvt.padLeft #"0" 16 (String.map Char.toLower (Word64.fmt StringCvt.HEX w))

fun takeWords 0 _ acc = List.rev acc
  | takeWords k g acc =
      let val (w, g') = R.nextWord g in takeWords (k - 1) g' (w :: acc) end

val ws = takeWords 3 (R.fromSeed 0w0) []
val () = print ("first 3 words (seed 0): " ^ String.concatWith " " (List.map hx ws) ^ "\n")

fun rolls 0 _ acc = List.rev acc
  | rolls k g acc =
      let val (i, g') = R.nextInt g 6 in rolls (k - 1) g' (i :: acc) end
val dice = rolls 10 (R.fromSeed 0w7) []
val () = print ("10 nextInt 6 (seed 7):  "
                ^ String.concatWith " " (List.map Int.toString dice) ^ "\n")

val (tok, _) = R.hexToken (R.fromInt 42) 16
val () = print ("hexToken 16 (seed 42):  " ^ tok ^ "\n")

val (alnum, _) = R.token (R.fromInt 123) "abcdefghijklmnopqrstuvwxyz" 12
val () = print ("token 12 (seed 123):    " ^ alnum ^ "\n")

(* Split into two independent streams; show the first word of each. *)
val (gl, gr) = R.split (R.fromSeed 0w999)
val (lw, _) = R.nextWord gl
val (rw, _) = R.nextWord gr
val () = print ("split (seed 999):       left=" ^ hx lw ^ " right=" ^ hx rw ^ "\n")

(* ---- draw and token helpers ------------------------------------------- *)

fun ints xs = String.concatWith " " (List.map Int.toString xs)

val g = R.fromString "demo/draws"              (* a named stream *)
val (deck, g) = R.shuffle g [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
val () = print ("shuffle 1..10:          " ^ ints deck ^ "\n")
val (picked, g) = R.sample g 3 ["ant", "bee", "cat", "dog", "eel", "fox"]
val () = print ("sample 3 of 6:          " ^ String.concatWith " " picked ^ "\n")
val (temp, g) = R.nextIntRange g (~40, 50)      (* half-open: ~40 .. 49 *)
val () = print ("nextIntRange (~40, 50): " ^ Int.toString temp ^ "\n")
val (id, g) = R.tokenBits g R.base62 128        (* shortest base62 token with 128 bits *)
val () = print ("tokenBits base62 128:   " ^ id ^ " (" ^ Int.toString (String.size id) ^ " chars)\n")
val (code, g) = R.numericCode g 6
val () = print ("numericCode 6:          " ^ code ^ "\n")
val (packed, _) = R.packedHexToken (R.fromSeed 0w0) 24   (* 16 digits per word *)
val () = print ("packedHexToken 24:      " ^ packed ^ "\n")
val () = print ("advance = 1000 steps:   "
                ^ Bool.toString (R.eq (R.advance (R.fromSeed 0w5) 1000,
                                       let fun go (0, g) = g | go (k, g) = go (k - 1, #2 (R.nextWord g))
                                       in go (1000, R.fromSeed 0w5) end)) ^ "\n")

(* ---- SplittableRandom: each child gets its own increment --------------- *)

structure S = SplittableRandom
val (parent, child) = S.split (S.fromSeed 0w999)
val (_, childGamma) = S.toWords child
val () = print ("SplittableRandom child: gamma=" ^ hx childGamma
                ^ " first=" ^ hx (#1 (S.nextWord child)) ^ "\n")
val (workers, _) = S.splits parent 3
val () = print ("three worker streams:   "
                ^ String.concatWith " " (List.map (fn w => #1 (S.hexToken w 8)) workers) ^ "\n")

(* ---- SecureRandom: the same token functions over HMAC_DRBG ------------- *)

(* DEMO ONLY: real entropy must be 32 or more bytes read from the operating
   system, never a constant. A fixed string is used so the output below is
   reproducible. *)
val demoEntropy = CharVector.tabulate (32, fn i => Char.chr (i * 8 + 1))
val drbg = HmacDrbg.instantiate
             {entropy = demoEntropy, nonce = "demo-nonce-00001", personalization = "sml-random demo"}
val (session, drbg) = SecureRandom.packedHexToken drbg 32
val () = print ("SecureRandom hex 32:    " ^ session ^ "\n")
val (verifier, drbg) = SecureRandom.tokenBits drbg SecureRandom.base64url 256
val () = print ("SecureRandom 256 bits:  " ^ verifier ^ "\n")
val (otp, _) = SecureRandom.numericCode drbg 6
val () = print ("SecureRandom code:      " ^ otp ^ "\n")
