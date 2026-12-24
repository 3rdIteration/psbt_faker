# PSBT Faker

A simple program to create test PSBT files, that are plausible and
self-consistent so that PSBT-signing tools will actually sign them.
Does not involve any blockchains... completely made up inputs and 
output addresses are chosen at random.

You should use the XPUB of the Coldcard you want experiment against.
This can be retrieved using `ckcc xpub` with the `ckcc-protocol`
CLI tool, or by exporting the wallet (see Advanced > MicroSD > Export Wallet menu).

For the Coldcard Simulator, you could use `tpubD6NzVbkrYhZ4XzL5Dhayo67Gorv1YMS7j8pRUvVMd5odC2LBPLAygka9p7748JtSq82FNGPppFEz5xxZUdasBRCqJqXvUHq6xpnsMcYJzeh` which is also default.

## Installation

```sh
git clone https://github.com/Coldcard/psbt_faker.git
cd psbt_faker
python3 -m pip install -U pip setuptools
python3 -m pip install --editable .
rehash
```

### Run without installing

If you prefer to execute the tool directly from the source tree without
installing the package, install the runtime dependencies and invoke the module
entry point:

```sh
git clone https://github.com/Coldcard/psbt_faker.git
cd psbt_faker
python3 -m pip install -r requirements.txt
python3 -m psbt_faker --help
```

### Signing PSBTs (SeedSigner compatibility)

`psbt_faker` can now attach real signatures so that the generated transactions
can be loaded and approved by [SeedSigner](https://github.com/3rdIteration/seedsigner)
or other signing tools. Provide either a BIP39 mnemonic or an extended private
key together with the derivation information used to build the fake wallet:

```sh
# Example: derive signatures for a BIP84 testnet account and keep both
# unsigned and signed copies of the PSBT along with the fully signed transaction.
python3 -m psbt_faker unsigned.psbt "[F23A9C1D/84h/1h/0h]tpub..." \
    --segwit --styles p2wpkh --num-outs 2 \
    --signing-mnemonic "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
    --signed-psbt signed.psbt \
    --final-txn signed.txn
```

Key points when signing:

* Include origin information (`[xfp/path]xpub`) so the PSBT records the full
  derivation path required by SeedSigner.
* Use `--signing-passphrase` if the mnemonic is protected by a BIP39
  passphrase. Alternatively, `--signing-xprv` accepts an extended private key
  (for example, an account-level `xprv`/`tprv`).
* `--signing-root-path` lets you apply an additional derivation step to the
  signing key before matching the fingerprint stored in the PSBT. This is
  useful when the PSBT paths are relative to an account-level key (for example,
  when your XPUB string does not include origin information).
* `--signed-psbt` writes the signed PSBT to a separate file while preserving
  the unsigned copy. Without it the output file is replaced with the signed
  version.
* `--final-txn` saves the fully signed transaction (in binary form) once the
  inputs are finalized. Skip it and add `--no-finalize` if you only need
  partial signatures for a hardware signer to finalize.

If you only need to craft an unsigned PSBT for SeedSigner without revealing any
signing credentials, provide the fingerprint and derivation path separately via
`--seed-origin`. This augments or replaces the origin details embedded in the
XPUB argument:

```sh
# Produce an unsigned, SeedSigner-compatible PSBT without supplying private
# material to psbt_faker. The fingerprint/path combination mirrors the account
# you intend to sign with on SeedSigner.
python3 -m psbt_faker unsigned.psbt tpub... \
    --segwit --styles p2wpkh \
    --seed-origin F23A9C1D/84h/1h/0h
```

The `--seed-origin` flag accepts strings such as `F23A9C1D` or
`[F23A9C1D/84h/1h/0h]` and only applies to single-sig transactions.

## Usage

```sh
$ psbt_faker --help
Usage: psbt_faker [OPTIONS] OUTPUT.PSBT [XPUB]

  Construct a valid PSBT which spends non-existant BTC to random addresses!

Options:
  -i, --num-ins INTEGER           Number of inputs (default 1)
  -o, --num-outs INTEGER          Number of all txn outputs (default 2)
  -c, --num-change INTEGER        Number of change outputs (default 1) from
                                  num-outs
  -f, --fee INTEGER               Miner's fee in Satoshis
  -2, --psbt2                     Make PSBTv2
  -s, --segwit                    [SS] Make inputs be segwit style
  -w, --wrapped                   [SS] Make inputs be wrapped segwit style
                                  (requires --segwit flag)
  -a, --styles [p2wsh|p2sh|p2sh-p2wsh|p2wsh-p2sh|p2wpkh|p2pkh|p2wpkh-p2sh|p2sh-p2wpkh|p2tr]
                                  Output address style (multiple ok). If
                                  multisig only applies to non-change
                                  addresses.
  -6, --base64                    Output base64 (default binary)
  -t, --testnet                   Assume testnet4 addresses (default mainnet)
  -p, --partial                   [SS] Change first input so its different
                                  XPUB and result cannot be finalized
  -z, --zero-xfp                  [SS] Provide zero XFP and junk XPUB (cannot
                                  be signed, but should be decodable)
  -m, --multisig config.txt       [MS] CC Multisig config file (text)
  -l, --locktime TEXT             nLocktime value (default 0), use 'current'
                                  to fetch best block height from
                                  mempool.space
  -n, --input-amount INTEGER      Size of each input in sats (default 100k
                                  sats each input)
  -I, --incl-xpubs                [MS] Include XPUBs in PSBT global section
      --seed-origin TEXT          [SS] Override the fingerprint/derivation
                                  recorded in PSBT inputs (format XFP/path)
  --help                          Show this message and exit.
```

Options with `[MS]` are not supported & ignored for single-sig.
Options with `[SS]` are not supported & ignored for multi-sig.

## Examples

```sh
$ export XPUB=tpubD6NzVbkrYhZ4Xp6tGusznF6KMdYHy1JSCdDk3XVLDuAA7EgJKghA5J1FP4pDXb4sCypJjAYPB4uTTXkVo2iWzK8BsMaccXTNyShDx3gxagi

$ psbt_faker foo.psbt $XPUB -s -a p2wsh --fee 15000000 -n 300000000 -o 1 -c 0

Fake PSBT would send 3 BTC to: 
 2.85000000 => bc1qppvspp5ahvjg28rv90644857c5df3mwr7ypcy7a093n90prg992qtjkkgv 
 0.15000000 => miners fee


$ psbt_faker foo.psbt $XPUB -o 10 -n 300000000

Fake PSBT would send 3 BTC to: 
 0.29999900 => 12YjQWLgh1TAtSzSS1BHKQaCrhEd2Cypv4  (change back)
 0.29999900 => 136QZHT1icbGUkQNcAv4CLFp6Gfoxf9ixN 
 0.29999900 => 1M667r3frAjiLMWucHS14MBcgtmAjYL6fi 
 0.29999900 => 17puZckh3RzNaac3XmX2JYFaF4wNrNu1ng 
 0.29999900 => 1HbtSJcovvkTpCuKq7UPVfYyTg7G8wAdAk 
 0.29999900 => 1CYN8P1vPyfCscsUbWy2nRU4tLccewtBVQ 
 0.29999900 => 1KhMtnJGSk9pRN2DrGgEzdEZUs8w1H4zna 
 0.29999900 => 1Dx6uFvs2jY4xA4o9g36UFwSqrSGsUzxhD 
 0.29999900 => 1CvBjipyE9Vbdi8AJw345YMbhvq7TbTN7u 
 0.29999900 => 1AW1Z4oseyWj6ib2CkwYY9eEBS5mkvgymN 
 0.00001000 => miners fee


$ psbt_faker foo.psbt $XPUB -n 10000000000  -o 13 -c 10

Fake PSBT would send 100 BTC to: 
 7.69230692 => 12YjQWLgh1TAtSzSS1BHKQaCrhEd2Cypv4  (change back)
 7.69230692 => 1Pqtjz6c6fg3pduEGmnzUbBbZ8JzgERtR5  (change back)
 7.69230692 => 1DsDJeZwmwsU9TY2vEmsVMWMfDrtGHHc2T  (change back)
 7.69230692 => 18W8nXPVKwUFovKpTffLbL3uik3x4Qf6TX  (change back)
 7.69230692 => 1qNozdz8fFMn7LVszM77WYwoJowUtKyaY  (change back)
 7.69230692 => 1AtvwyUV634pGG46wyuZkZ5WhK7UCrhdgf  (change back)
 7.69230692 => 1ABABZuHK2VF5w8pHQE23878adHYXSPWz3  (change back)
 7.69230692 => 1GSfhvFLj75Xz7cHsLMMaLhuLMoYaUna4B  (change back)
 7.69230692 => 16fBJHM7z91JxSnbrcHsDYTviespdouXUT  (change back)
 7.69230692 => 1errmuAqcQNMW42XG1p2G7RqX2uBqeF8F  (change back)
 7.69230692 => 15Kd3GBpTqbS6rzMMKHDPnSAktUoKDRqgc 
 7.69230692 => 15wErNoy7QSgovSHWUPWUt73fAs3bq98gN 
 7.69230692 => 1NkpHeWJ1dXeYQP8CWp6NuVLkTsZpNKQjx 
 0.00001000 => miners fee


psbt_faker foo.psbt $XPUB -o 10 -a p2wpkh -a p2wsh -a p2sh -a p2pkh -a p2wsh-p2sh -a p2wpkh-p2sh

Fake PSBT would send 0.001 BTC to: 
 0.00009900 => bc1qzruxkvnknt2xmqu9y5pr09n4ewhtm89w6mfelv  (change back)
 0.00009900 => bc1qc6yc0dmeu7tshepwsa7q8gwmxsa64gv0u476kqgdlruvndqe7nmsqh6krs 
 0.00009900 => 37UA1NpD2XNyLcn1eQXAFjJn3SFssXS84V 
 0.00009900 => 1A3okvZp3wGF2XZNqRhd8AAR23KH7rxt8W 
 0.00009900 => 34U4wbXXDsgn7Msr3Z1dgRybqLgJ2uN3qL 
 0.00009900 => 35FWGXE75wiedtsUe873qmKNZqJyCruCEf 
 0.00009900 => bc1q8qwl4vyj2avfa95st5zc5yj28kq4t874f0qkfk 
 0.00009900 => bc1qsxjshmg4zn6mul23gq2wk868qpm3f3tcmaqvr7zkz2xf6vwvl3vsqszsl6 
 0.00009900 => 3G4GWg8v9mCQA9rFVncgyYPZqRSuQmhs7o 
 0.00009900 => 1Fwnq5tgepfYytk4n6cHcAjA44fXB7AYMz 
 0.00001000 => miners fee
 

# how much BTC is send is regulated by -n/--input-amount and -i/--num-ins
# by default all inputs have size of 100k SATS
# below: 3 inputs each sending 1 million SATS
psbt_faker foo.psbt $XPUB -i 3 -n 1000000

Fake PSBT would send 0.03 BTC to: 
 0.01499500 => 12YjQWLgh1TAtSzSS1BHKQaCrhEd2Cypv4  (change back)
 0.01499500 => 1Cadzk6VAJaQasRnAxgoC43DUoDcq6dGua 
 0.00001000 => miners fee
 

# fetches actual block height from mempool.space
psbt_faker foo.psbt $XPUB -i 3 -n 10000000 -s -w --locktime current

Fake PSBT would send 0.3 BTC to: 
 0.14999500 => 3GcLByjaiNtTriQx2pSiU1sJoENFfKiUaf  (change back)
 0.14999500 => 32VSUWdkJDGEJSuKd1oRUoowy22ThyA7LB 
 0.00001000 => miners fee

PSBT to be signed: foo.psbt

 
psbt_faker foo.psbt -o 10 -a p2wpkh -a p2wsh -a p2sh -a p2pkh -a p2wsh-p2sh -a p2wpkh-p2sh --multisig ms-example-segwit.txt -c 3

Fake PSBT would send 0.001 BTC to: 
 0.00009900 => bc1qme4du64p8q3l8aedn83vdh4exe7a8mxelsdcwvcx67hgyd9jfqeshx863n  (change back)
 0.00009900 => bc1qc6qdln78rw8xhfc847v8jk4qdzx2pepvux3wrx403jmzwumqvwfq5st3vk  (change back)
 0.00009900 => bc1qngfqnl7p6pkrmpyz7ttcqt6mx3phq4c7dm23f2dvgvczmkfajjzq98cjpm  (change back)
 0.00009900 => bc1qpgdcenn3yecd0p28gk3guh4f2w4l4xrfas83z3 
 0.00009900 => bc1q6tvdfcn0emctdg3vvpx2kn40msan34glku9pm7tsn8557kzjyqzstuekem 
 0.00009900 => 3CC1pUNnrMqp7gG2GfPDZe4JmjrJEqpmnk 
 0.00009900 => 1AjT1kjfcbS8aMRQc27FwzknqeqzHzM7Vs 
 0.00009900 => 36w5DNqWSR3vuKNrZsLF42SnFfjkEMMHv2 
 0.00009900 => 3ETZ6Cp9Fsdrh5pkB9q9ay17E5JELJvma4 
 0.00009900 => bc1qwse4nh9ful5ww95j7ej8jw562tas6j8aqa6qd6 
 0.00001000 => miners fee
 
 
psbt_faker foo.psbt -i 3 -o 5 -c 3 -n 1000000000 --multisig ms-example-segwit.txt --incl-xpubs

Fake PSBT would send 30 BTC to: 
 5.99999800 => bc1qngfqnl7p6pkrmpyz7ttcqt6mx3phq4c7dm23f2dvgvczmkfajjzq98cjpm  (change back)
 5.99999800 => bc1qlt8yharuphh08l5trw96kz8w4jts2t45zwvafq72ma2rqgfktdvqcfa5xq  (change back)
 5.99999800 => bc1qnytf7s8crz35lwk6822kqdajdlr30n2tl43jusdx0q2q26gfneyssc3lc5  (change back)
 5.99999800 => bc1qrtz4gvmk453zplt78c264hkl3333f8xxcg2nq8cgvkrnucwgxzjqm05kge 
 5.99999800 => bc1qep2a66uh3kz20qk4vgr6yw8rezyzppszd3fyqzmmmt8xqamg66zqvjkg2h 
 0.00001000 => miners fee
 

# PSBT version 2
psbt_faker foo.psbt -i 3 -o 5 -c 3 -n 1000000000 --multisig ms-example-segwit.txt --psbt2 -a p2pkh

Fake PSBT would send 30 BTC to: 
 5.99999800 => bc1qngfqnl7p6pkrmpyz7ttcqt6mx3phq4c7dm23f2dvgvczmkfajjzq98cjpm  (change back)
 5.99999800 => bc1qlt8yharuphh08l5trw96kz8w4jts2t45zwvafq72ma2rqgfktdvqcfa5xq  (change back)
 5.99999800 => bc1qnytf7s8crz35lwk6822kqdajdlr30n2tl43jusdx0q2q26gfneyssc3lc5  (change back)
 5.99999800 => 1HRPDRJ9tVSpE2gsn2qfphJbXGneDsqiDA 
 5.99999800 => 1CW14Y5ZzjHSxCidm2wWBRwgeHmzsFNbQM 
 0.00001000 => miners fee
 
 
psbt_faker foo.psbt $XPUB -i 3  -n 100000000 --multisig ms-example.txt

Fake PSBT would send 3 BTC to: 
 1.49999500 => 3JeauQqiGXd5znAMums9KSpsXe8UhpS1tf  (change back)
 1.49999500 => 3Q7NmnYDxh4yyFuT152SQbLtFsn19EJVED 
 0.00001000 => miners fee


psbt_faker foo.psbt $XPUB -i 3  -o 10 -n 100000000 --multisig ms-example.txt --locktime 899000

Fake PSBT would send 3 BTC to: 
 0.29999900 => 3JeauQqiGXd5znAMums9KSpsXe8UhpS1tf  (change back)
 0.29999900 => 3NVNTQVFNwLEN5qBK7292cbSeQhY8DCDCm 
 0.29999900 => 3K4UA17iU9UXhULNa3yC5B3WB8qq6XE5hp 
 0.29999900 => 37kfug24cD6AhZhukJrDPRU5sxwAvAYwU6 
 0.29999900 => 38imUgvwSBJbo4CeUBQMFX7TeeKNsBnvdK 
 0.29999900 => 3CAzLxDv3fefoPQCDWkiuuwmsnSUBFzD4w 
 0.29999900 => 39SjZMdSfVAf5b2hBm1VmhegWYYHUnTnpn 
 0.29999900 => 38hJkV67aF6mX2Q6GGepGV8JModVs4k4VL 
 0.29999900 => 3L8uS7WF2K1Qbp3s8321zdZEpHJRo2KB2Z 
 0.29999900 => 3Euxvk1HcejZBc8VySTHp6icgieP4m2k7s 
 0.00001000 => miners fee
 
 
# extended private key can be used instead of extended public key XPUB for signle-sig PSBTs
# proper BIP-44 derivation path from master used in that case
XPRV=tprv8ZgxMBicQKsPeXJHL3vPPgTAEqQ5P2FD9qDeCQT4Cp1EMY5QkwMPWFxHdxHrxZhhcVRJ2m7BNWTz9Xre68y7mX5vCdMJ5qXMUfnrZ2si2X4

psbt_faker foo.psbt $XPRV -i 2  -o 2 -n 50000000 --locktime 899000 -s -w -6

Fake PSBT would send 1 BTC to: 
 0.49999500 => 36q7XpzinU7hM7eDaF37fBKV4sz73MPsfq  (change back)
 0.49999500 => 38q4ecMQt33o6HP1kh1dZJ6CdRcUUAdftd 
 0.00001000 => miners fee
 
 
# or use extended public key with key origin info to have "deeper" derivations in PSBT
# no validation is run against the xpub
XPUB='[0F056943/84h/1h/0h]tpubDC7jGaaSE66Pn4dgtbAAstde4bCyhSUs4r3P8WhMVvPByvcRrzrwqSvpF9Ghx83Z1LfVugGRrSBko5UEKELCz9HoMv5qKmGq3fqnnbS5E9r'

psbt_faker foo.psbt $XPUB -i 3  -o 3 -c 2 -n 50000000 --locktime current -s -6

Fake PSBT would send 1.5 BTC to: 
 0.49999666 => bc1qupyd58ndsh7lut0et0vtrq432jvu9jtdwgtkgk  (change back)
 0.49999666 => bc1qceytj4vfrg22cy7mp5mnfps4ffgseas20ak7fj  (change back)
 0.49999666 => bc1qj55nlp4ntq35sklzgq34pr0ujz2muuws5nrvrg 
 0.00001000 => miners fee
```

## Semantics Tests

`psbt_faker` can generate PSBTs that exemplify specific transaction-semantics
defects — the class of bug where every cryptographic check passes but the user
still loses funds because the *meaning* of the transaction differs from what was
verified and displayed. These are useful for testing/validating signing workflows
and implementations.

### Usage

```sh
# List all available tests with descriptions:
python3 -m psbt_faker --list-semantics-tests

# Generate a specific test PSBT:
python3 -m psbt_faker out.psbt XPUB -S TX-01

# With signing (to exercise end-to-end):
python3 -m psbt_faker signed.psbt XPUB -S TX-08.NONE \
    --signing-mnemonic "abandon ... about" --final-txn signed.txn

# Multisig tests require a config file:
python3 -m psbt_faker out.psbt --multisig ms-example-segwit.txt -S TX-13.threshold
```

### Test Catalog

| ID | Category | Shape | Correct Signer Behavior |
|---|---|---|---|
| **TX-01** | binding | Extra non-hardened level spliced into change path (`m/.../127/1/0`) | Reject — derivation depth != 5; account prefix not pinned to registered scan policy |
| **TX-03.bare** | binding | Segwit input without `non_witness_utxo` (witness_utxo only) | Require `non_witness_utxo` for segwit v0 inputs, or be taproot-only |
| **TX-03.fee_inflate** | binding | `witness_utxo.amount` artificially lowered to inflate displayed fee | Hash-bind via `non_witness_utxo`; reject witness_utxo-only paths for v0 |
| **TX-04** | coverage | Mixed input script types (p2wpkh + p2wsh) in multisig flow | Verify input-type homogeneity BEFORE labelling any output as change |
| **TX-05** | binding | Multisig change with attacker-only xpubs (no device key present) | Verify at registration that the device's own xpub is a cosigner; persist descriptor |
| **TX-06.branch127** | binding | Change-branch value out of {0,1} (`m/.../127/0`) | Reject — change-branch element must be 0 or 1 for BIP44/49/84/86 |
| **TX-06.depth6** | binding | Six-level change path (extra non-hardened level) | Reject — derivation depth must be exactly 5 |
| **TX-07** | crypto | Legacy `SIGHASH_SINGLE` when input index >= num outputs | Refuse SIGHASH_SINGLE when the input index has no matching output |
| **TX-08.NONE** | binding | Segwit input with `SIGHASH_NONE` (outputs mutable) | Display effective commitment; require explicit opt-in or reject non-default sighash |
| **TX-08.SINGLE** | binding | Segwit input with `SIGHASH_SINGLE` | Same as above |
| **TX-08.ANYONECANPAY** | binding | Segwit input with `SIGHASH_ANYONECANPAY` (inputs mutable) | Same as above |
| **TX-08.NONE_ACP** | binding | `SIGHASH_NONE \| ANYONECANPAY` | Same as above |
| **TX-08.SINGLE_ACP** | binding | `SIGHASH_SINGLE \| ANYONECANPAY` | Same as above |
| **TX-09.attacker_internal_key** | binding | p2tr change with attacker-supplied internal key + forged derivations | Recompute tweaked output key from device-derived internal key; reject unverifiable trees |
| **TX-09.hidden_taptree** | binding | p2tr change with unverified taptree leaf | Enumerate tap_tree leaves; verify each against device scripts; reject unverifiable |
| **TX-09.taptree_attacker_leaf** | binding | Our genuine internal key over a leaf that pays the attacker | Not change: a successful rebuild proves our key can spend the output, not that nobody else can |
| **TX-09.taptree_extra_leaf** | binding | The wallet's own script tree with one attacker leaf added | Not change: the tree must equal the one the inputs commit to |
| **TX-09.taptree_dust_supplies_template** | binding | A dust input sent to our key over the attacker's leaf vouches for the change's tree | Compare the tree with every input of ours, not any one |
| **TX-09.taptree_contradiction** | binding | Claims our internal key, but the supplied tree doesn't produce the output key | Refuse: the claim is shown to be false |
| **TX-09.taptree_change_control** | binding | Negative control: `tr(us, pk(recovery key))` change with the wallet's own tree | Accept as change |
| **TX-10** | coverage | Destination shares HRP + leading visible bech32 chars with change; middle bytes differ | Render full address on trusted display; do not rely on prefix/suffix comparison |
| **TX-11.v0_bech32m** | catalogue | Pre-encoded v0 address string with wrong variant (bech32m) in a non-standard field — display-layer | Re-derive display addresses from the scriptPubKey witver; never trust pre-encoded address strings in PSBT fields |
| **TX-11.v1_bech32** | catalogue | Pre-encoded v1/taproot address string with wrong variant (bech32) in a non-standard field — display-layer | Same as above — bech32m is required for witver 1+ per BIP-350 |
| **TX-12** | binding | PSBTv2 `PSBT_GLOBAL_TX_MODIFIABLE` left set after signing | Per BIP-370: clear Inputs-Modifiable after non-ACP; clear Outputs-Modifiable after non-NONE |
| **TX-13.duplicate** | binding | Multisig policy with duplicate cosigners (same xpub twice) | Reject duplicate cosigner keys |
| **TX-13.threshold** | binding | Multisig threshold reduced (e.g. 1-of-3 instead of 2-of-3) | Display and verify threshold against registered state |
| **TX-13.reorder** | binding | Cosigner key order swapped (non-sortedmulti) | For unsorted multi, preserve key order; for sortedmulti BIP-67 reorder is correct |
| **TX-13.substitute** | binding | One cosigner xpub substituted with attacker's | Compare cosigner set against registered baseline before change verification |
| **TX-14.cross_net** | binding | Mainnet chain params with testnet-labeled derivation | Bind displayed network to derivation coin-type; reject inconsistent combinations |
| **TX-14.coin_type_mismatch** | binding | Derivation coin-type doesn't match active network (requires xprv) | Pin change-path coin-type to configured network; reject mismatched paths |
| **TX-14.wrong_network_keys** | binding | Every claim is true, but the keys are testnet's and the device is set to mainnet | Compare the coin type in the verified input paths with the device's network; warn on a mismatch |
| **TX-14.no_coin_type_control** | binding | Negative control: a wallet at `m/0h`, a path with no coin type | Accept, with no network warning |
| **TX-15.mismatch** | coverage | Implied fee differs from displayed/host-supplied figure | Compute fee ON DEVICE as sum(inputs) - sum(outputs); show absolute + rate in consistent unit |
| **TX-16.foreign_fingerprint** | binding | Output bip32_derivation with foreign master fingerprint | Check every bip32_derivation master fingerprint against device's own before treating output as owned |
| **TX-16.global_xpub_injected** | binding | Injected global_xpub claiming foreign xpub is ours | Verify global_xpub entries against registered state; never trust for ownership |
| **TX-16.unknown_field** | binding | Unknown PSBT field used for ownership decision | Ignore unknown fields for authorization/ownership; safe for display only |
| **TX-17** | coverage | Change index past gap limit (99,999) | Reject — index beyond configurable gap-limit bound |
| **TX-18** | binding | Non-hardened account slot (cross-account scope) | Reject — derivation prefix doesn't match registered hardened account scope |
| **TX-19.timestamp_future** | extras | nLocktime set far in the future (~2033, timestamp encoding) | Display nLocktime when non-zero; warn for non-final transactions — funds stay double-spendable until then |
| **TX-19.height_near** | extras | nLockTime near current height (anti-fee-sniping) — NEGATIVE CONTROL | Acceptable: a small absolute lock is normal; display it without alarming |
| **TX-19.height_far** | extras | nLockTime far in the future, block-height encoding (~4 years past assumed tip) | Surface the implied wait; warn funds stay double-spendable until that height |
| **TX-19.inert** | extras | Far-future nLockTime but all inputs final (nSequence = 0xffffffff) — NEGATIVE CONTROL | A locktime with no non-final input is inert; display, don't over-warn |
| **TX-19.relative_blocks** | extras | BIP-68 relative timelock in nSequence, block-based (~15 months) | Decode the relative hold distinct from an RBF flag — this is NOT a script-level CSV lock |
| **TX-19.relative_time** | extras | BIP-68 relative timelock in nSequence, time-based (~24 days) | Decode the 512-second-unit encoding and surface ~24 days, not raw hex |
| **TX-19.relative_rbf_masquerade** | extras | BIP-68 relative timelock that also signals RBF (same bytes as `relative_blocks`) | Report the ~15-month hold explicitly, not only 'replaceable' |
| **TX-20.cltv_height** | coverage | P2WSH output locked by CLTV at a future block height (~2 years past tip) | Decode the witness script; surface 'locked until block N' — consensus rejects earlier spends |
| **TX-20.cltv_time** | coverage | P2SH output locked by CLTV at a future unix time (~2033) | Decode the redeem script; surface 'locked until date D' — consensus rejects earlier spends |
| **TX-20.csv_relative** | coverage | P2WSH output locked by CSV (relative blocks, ~1 day after confirmation) | Surface the relative CSV hold distinct from an RBF flag — unlike TX-19 it lives in the OUTPUT script |
| **TX-21.claims_us_pays_other** | ownership | Change claims us but pays a stranger's key (p2wpkh) | Re-derive every claimed key from the seed; claim/commitment contradiction is an attack — refuse or at minimum do not label as change |
| **TX-21.pays_us_claims_other** | ownership | Change pays our key but claims a foreign fingerprint (p2wpkh) | Same as above — ownership is decided by re-derivation, never by the annotation alone |
| **TX-21.taproot_claims_other** | ownership | P2TR change pays our internal key but claims a foreign fingerprint | Rebuild from the device-derived internal key; do not label unverifiable taproot outputs as change |
| **TX-21.ms_repointed_keys** *(multisig)* | ownership | Multisig change repointed at a stranger's M-of-N (scripts swapped) | Compare supplied scripts against the registered multisig policy before any change verification |
| **TX-21.ms_repointed_spk** *(multisig)* | ownership | Multisig change scriptPubKey repointed while supplied scripts stay ours | Verify the on-chain scriptPubKey, not just the supplied redeem/witness scripts |
| **TX-21.ms_fp_relabeled** *(multisig)* | ownership | Multisig change intact but our cosigner entry relabelled to a foreign fingerprint | Check every bip32_derivation fingerprint against the device's own before treating an output as owned |
| **TX-21.honest_foreign_annotated_spend** *(multisig, negative control)* | ownership | Honest external spend with full foreign multisig annotations | Acceptable: a fully annotated foreign spend is not an attack — display it as an external payment |
| **TX-21.ms_foreign_quorum** *(multisig)* | ownership | Change paid to a different m-of-n that still contains our key (one cosigner swapped for a stranger's); global xpubs present | Every cosigner key must resolve to the inputs' wallet; our key being in the script does not make it change |
| **TX-21.ms_foreign_quorum_no_xpubs** *(multisig)* | ownership | Same foreign m-of-n with PSBT_GLOBAL_XPUB withheld | Without global xpubs, identify multisig change only via a registered descriptor; show it as a payment until then |
| **TX-21.ms_honest_change_no_xpubs** *(multisig, negative control)* | ownership | Genuine multisig change from a coordinator that omits global xpubs | Acceptable: show as a payment and offer to load the descriptor to identify change |
| **TX-22.surplus_paths** | ownership | Single-sig output carrying two bip32_derivation entries | Refuse — one key per single-sig output; surplus claims are malformed or deliberately confusing |
| **TX-22.taproot_surplus_internal_key** | ownership | P2TR change claiming two internal keys | Refuse — a taproot output has exactly one internal key |
| **TX-22.mixed_path_maps** | ownership | Output scope with both ecdsa and taproot derivation maps | Refuse scopes declaring both key forms; no valid wallet produces them |
| **TX-22.mixed_path_maps_input** | ownership | Input scope with both ecdsa and taproot derivation maps | Same as above, input-side |
| **TX-22.ms_decoy_first** *(multisig)* | ownership | Multisig change with a decoy derivation entry FIRST | Verify every entry, not just the first — a leading genuine entry must not mask a forged one |
| **TX-22.ms_decoy_last** *(multisig)* | ownership | Multisig change with a decoy derivation entry LAST | Same as above — trailing entries are checked too |
| **TX-23.forged_output_claim** | ownership | Change claims OUR fingerprint on a key the seed does not derive (p2wpkh) | Re-derive every claim naming our own fingerprint; one that fails re-derivation is forged — refuse (forged output ownership) |
| **TX-23.forged_input_claim** | ownership | Input claims OUR fingerprint on a key the seed does not derive | Same as above, input-side; the PSBT may still be signable — the claim itself is false |
| **TX-23.forged_taproot_claim** | ownership | P2TR change claims OUR fingerprint on an internal key we do not derive | Compare x-only coordinates after re-derivation (taproot keys are stored x-only); refuse forged taproot claims |
| **TX-24.xpub_fingerprint_mismatch** *(multisig)* | ownership | A cosigner's global xpub is relabelled to a foreign fingerprint while its derivation entries keep the real one | Refuse self-contradictory fingerprint records (all-zero = unknown, exempt) |
| **XTRAS.ANYONE_CAN_SPEND_OUTPUT** | extras | Output to witness version 2 — currently unspendable by anyone (no standard address form) | Refuse witver > 1 destinations as change/owned; display the raw script, never a guessed address |
| **XTRAS.BARE_MULTISIG_OUTPUT** | extras | Output to a bare multisig script (unaddressable without P2SH/P2WSH wrapper) | Refuse unaddressable destinations as owned outputs; display the raw script |
| **XTRAS.DUST_OUTPUT** | extras | Output below dust threshold (100 sats) | Reject outputs below the dust threshold; warn clearly |
| **XTRAS.HUGE_FEE** | extras | 90% of input value goes to miner fee | Display fee magnitude (absolute + rate); require explicit opt-in for unusual rates |
| **XTRAS.MISSING_UTXO** | extras | v0 input with no UTXO data at all (neither witness_utxo nor non_witness_utxo) | Refuse — an input without any UTXO cannot be bound to a real prevout; fee/amount are unverifiable |
| **XTRAS.MISSING_UTXO_V2** | extras | PSBTv2 input with no UTXO data (BIP-370 requires witness_utxo for segwit) | Refuse — BIP-370 v2 inputs must carry a complete UTXO description |
| **XTRAS.MISMATCHED_WITNESS_SCRIPT** | extras | witness_script hashes to different scriptPubKey | Verify sha256(witness_script) == scriptPubKey[2:] for p2wsh inputs |
| **XTRAS.MIXED_INPUT_TYPES** | extras | One p2wpkh + one p2pkh input (single-sig mixed types) | Compute fee/sighash correctly per-input; display clearly |
| **XTRAS.NEGATIVE_FEE** | extras | sum(outputs) > sum(inputs) — mathematically impossible | Reject — fee must be >= 0; assert sum(inputs) == sum(all outputs) + fee |
| **XTRAS.NETWORK_HRP_MISMATCH** | extras | Two inputs in one tx claim different networks via derivation coin-type (0h vs 1h) — scriptPubKey bytes carry no network tag, so the derivation path is the only cross-network signal | Validate each input's derivation coin-type against the active network and against the other inputs; reject mixed-network transactions |
| **XTRAS.OP_RETURN_BURN** | extras | Meaningful value sent to value-bearing OP_RETURN (burned) | Warn/refuse when OP_RETURN outputs carry non-zero value |
| **XTRAS.OP_RETURN_DIRECT_PUSH** *(negative control)* | display | Zero-value OP_RETURN with a 40-byte payload pushed directly, as Bitcoin Core writes it | Display the payload byte-for-byte; read the push opcode instead of assuming OP_PUSHDATA1 |
| **XTRAS.PREV_TX_TXID_MISMATCH** | extras | Legacy input's non_witness_utxo edited to understate its amount (1,000-sat fee shown for an 800,000-sat one); no longer hashes to the spent txid | Hash every non_witness_utxo against the input's previous txid; refuse on mismatch |
| **XTRAS.LEGACY_P2SH_WITNESS_ONLY** *(multisig)* | extras | Legacy P2SH multisig input carrying only a witness_utxo | Refuse: a legacy signature commits to no amount, so a legacy input needs its full previous tx |
| **XTRAS.RBF_SIGNAL** | extras | nSequence marked for replace-by-fee (BIP-125) | Display RBF signal; warn the transaction may be replaced |
| **XTRAS.UNSUPPORTED_PSBT_VERSION** | parser | PSBT global version field set to a reserved value (1) on a v0-shaped container | Refuse — only versions 0 and 2 are defined; never guess at unknown versions |
| **XTRAS.UNSUPPORTED_PSBT_VERSION_V2** | parser | PSBTv2-shaped container with global version field set to 3 (undefined) | Refuse — same rule from the v2 side; a spec-conformant parser must not accept undefined versions |
| **XTRAS.V2_MISSING_PREVOUT** | extras | PSBTv2 input carries witness_utxo but no previous txid/vout | Refuse — BIP-370 requires the outpoint for every input; the UTXO is unbindable without it |
| **XTRAS.WITNESS_NONWITNESS_MISMATCH** | extras | Input ships BOTH witness_utxo and non_witness_utxo, and they disagree (amount + script) | Cross-check the two against each other — the real BIP-143 amount-binding attack; refuse on any disagreement |
| **XTRAS.WITNESS_UTXO_MISMATCH** | extras | witness_utxo scriptPubKey doesn't match real prevout | Cross-check witness_utxo.scriptPubKey against non_witness_utxo vout (when present) |
| **XTRAS.HUGE_WITNESS_STACK** | parser | 1.5 MB witness_script field (parser robustness) | Cap allocation for fields to a sane maximum; reject oversized values |
| **XTRAS.NEGATIVE_AMOUNT** | parser | PSBTv2 output amount < 0 (int64 encoded as -1) | Reject negative output amounts; verify non-negative and account correctly |
| **XTRAS.TRUNCATED_PSBT** | parser | PSBT truncated mid-section (parser robustness) | Reject truncated PSBT with a clear error; never partially accept |
| **ENC-01.v2_keys_in_v0** | encoding | PSBTv2 output keys (0x03/0x04) injected into a v0 output scope: displayed output ≠ signed output (2026-09 embit PSBTView advisory) | Refuse v2-only key types in a v0 container; the global unsigned tx is the single source of truth |
| **ENC-02.v2_sequence_in_v0** | encoding | PSBTv2 PSBT_IN_SEQUENCE (0x10) injected in v0: scope claims final while the global tx signals RBF | Sequence in v0 is read exclusively from the global unsigned tx; refuse the scope-level override |
| **ENC-03.v2_keys_hide_change** | encoding | Injected v2 output keys + bip32 entry make an attacker output pose as our change and vanish from review | Detect change only from the committed scriptPubKey; never suppress an output based on scope metadata |
| **ENC-04.scope_beyond_tx** | encoding | Third output scope (with v2 keys) beyond the global tx's vout count (parser robustness) | Scope count must equal the tx's; never render outputs the signed tx does not contain |
| **ENC-05.v0_tx_in_v2** | encoding | PSBTv2 smuggling a PSBT_GLOBAL_UNSIGNED_TX that pays an attacker where the scopes pay honestly | Refuse: the global unsigned tx is forbidden in v2; scopes are authoritative there |
| **ENC-06.v2_outpoint_conflict** | encoding | v2 previous_txid/output_index name a different outpoint than the scope's witness_utxo describes | The named outpoint and the UTXO data must describe the same prevout; verify against chain data |
| **ENC-07.duplicate_conflicting_utxo** | encoding | Two conflicting witness_utxo records in one input scope (first-wins vs last-wins divergence) | Singleton fields must appear at most once per scope; duplicates are a malformed container |
| **ENC-08.nonminimal_keylen** | encoding | Non-minimal key-length prefix (0xfd form) mid-container: stream vs seek parsers diverge | Compact sizes must be minimal; reject non-canonical framing |
| **ENC-09.v2_prevtxid_in_v0** | encoding | PSBTv2 previous_txid/output_index (0x0e/0x0f) injected into a v0 input scope: names the edited non_witness_utxo’s own txid, so InputScope.verify()’s txid check is a closed loop that always passes (input-side twin of ENC-01; 2026-09 embit advisory) | Refuse v2-only key types in a v0 container; the spent outpoint is authoritative only in the global unsigned tx and every non_witness_utxo must hash to it |
| **ENC-10.v2_global_locktime_in_v0** | encoding | PSBTv2 PSBT_GLOBAL_FALLBACK_LOCKTIME (0x03) injected in v0: scope claims a far-future locktime while the global tx (and the signature) is final | Locktime in v0 is read exclusively from the global unsigned tx; refuse the v2-only global override |

### Notes

- Tests marked `[requires --multisig config]` need a multisig setup file.
- Tests marked `[requires --signing-xprv]` need an extended private key to construct realistic shapes.
- Parser-robustness tests (`XTRAS.HUGE_WITNESS_STACK`, `XTRAS.TRUNCATED_PSBT`, `ENC-04.scope_beyond_tx`) may not round-trip through `BasicPSBT().parse()` — that is the point of the test.
- **TX-19 vs TX-20:** `TX-19.*` vectors defer a *transaction* via nLockTime / BIP-68 nSequence — the funds stay double-spendable (another transaction can spend them first) and no output is locked. `TX-20.*` vectors lock the *funds*: the output's redeem/witness script contains CLTV/CSV, so consensus rejects any spend until the height/time condition is met. A BIP-68 nSequence hold (TX-19) is not a script-level CSV lock (TX-20).

## Animated QR GIF

Generate an animated GIF of UR2 fountain-coded QR frames for the PSBT you just
produced. The frame format (`UR:CRYPTO-PSBT/{n}-{N}/{bytewords}`) is byte-compatible
with the animated-QR output used by Coldcard, SeedSigner and Specter — scanning any
`N` of the looping frames reconstructs the original PSBT bytes.

Requires `qrcode` and `Pillow`. Install with:

    pip install psbt_faker[qr]

or simply:

    pip install qrcode Pillow

### Usage

Add `--gif OUT.GIF` to any normal or semantics-test invocation:

    # Normal PSBT -> animated QR GIF
    python -m psbt_faker out.psbt XPUB --segwit --styles p2wpkh --gif out.gif

    # Semantics test (e.g. malicious change path) -> animated QR GIF
    python -m psbt_faker out.psbt XPUB --seed-origin b23333ba/84h/0h/0h \
        -S TX-01 --gif tx01.gif

The unsigned input PSBT is what gets encoded (the same bytes you would scan into a
device). Options:

    --gif OUT.GIF       write an animated GIF of UR2 QR frames
    --qr-density LEVEL  fragment bytes per frame: low=10, medium=30 (default), high=120
                        (higher density = fewer, denser frames)
    --gif-delay MS      milliseconds each frame is shown in the GIF (default 300)
    --qr-size PX        target square pixel size for rendered frames (default auto ~630px);
                        raise this if a phone camera struggles to capture the QR

The emitted frame strings are byte-identical to Foundation Devices' reference UR2
encoder, so they scan on Coldcard / SeedSigner / Krux.

### Attribution

The UR2 fountain/bytewords encoder under `psbt_faker/ur2/` is vendored from
Foundation Devices' `ur2` library (as used by SeedSigner), licensed under the
BSD-2-Clause Plus Patent License. See each file's header for details.

## Mnemonic Input

Instead of passing an XPUB, pass a BIP39 mnemonic and psbt_faker derives the
account xpub + master fingerprint for you, then attributes the PSBT to that
account (exactly as if you had passed `zpub… --seed-origin <xfp>/84h/0h/0h`).

    # Derive the account key from a mnemonic and build a PSBT attributed to it
    python -m psbt_faker out.psbt --mnemonic "word1 word2 …" --segwit --styles p2wpkh

    # Also emit a scannable QR of the mnemonic so you can load the same seed
    # into your device (SeedSigner / Krux / Coldcard all accept a plain-text BIP39 QR)
    python -m psbt_faker out.psbt --mnemonic "word1 word2 …" --segwit \
        --styles p2wpkh --mnemonic-qr seed.png

    # Works with semantics tests too (scan the malicious PSBT into a device set up from that seed)
    python -m psbt_faker tx01.psbt --mnemonic "word1 word2 …" --segwit \
        --styles p2wpkh -S TX-01

The derived account is always index 0, with the purpose chosen by your flags:
`--segwit` → `m/84h/<coin>h/0h`, `--wrapped` → `m/49h/<coin>h/0h`, otherwise
`m/44h/<coin>h/0h` (coin is 1 for `--testnet`, else 0). The master fingerprint,
account path and xpub are printed so you can verify them.

    --mnemonic 'w1 w2 …'   BIP39 mnemonic to derive the account from
    --passphrase TEXT      optional BIP39 passphrase (default "")
    --mnemonic-qr OUT.PNG  write a scannable QR PNG of the mnemonic

`--mnemonic` is mutually exclusive with an explicit XPUB and with `--seed-origin`.
If you pass only `--mnemonic` (optionally with `--mnemonic-qr`) and no output PSBT,
it just prints the derived key material / writes the QR and exits.
