use shield_core::shld::container::{
    decode_and_decrypt_container, encode_container, SectionInput, ShldHeader,
};
use shield_core::shld::isa;
use shield_core::shld::perm::OpcodePermutation;
use shield_core::shld::vmp::{build_m1_1_golden_sections, METHODS_HEADER_SIZE, METHOD_META_SIZE, POOL_HEADER_SIZE};

#[test]
fn golden_container_roundtrip_decodes_three_sections() {
    let key = [0x11u8; 32];
    let base_nonce = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
    let header = ShldHeader::new(base_nonce, *b"GOLD", 0, 1);

    let golden = build_m1_1_golden_sections(0x5348_4c44_0001_0001).unwrap();
    assert_eq!(golden.isa_bytes.len(), 256);
    assert_eq!(golden.pools_bytes.len(), POOL_HEADER_SIZE);
    assert!(golden.methods_bytes.len() > METHODS_HEADER_SIZE + 2 * METHOD_META_SIZE);

    let encoded = encode_container(
        header.clone(),
        &[
            SectionInput {
                section_type: isa::section::VMP_ISA,
                flags: 0,
                plaintext: golden.isa_bytes.clone(),
            },
            SectionInput {
                section_type: isa::section::VMP_POOLS,
                flags: 0,
                plaintext: golden.pools_bytes.clone(),
            },
            SectionInput {
                section_type: isa::section::VMP_METHODS,
                flags: 0,
                plaintext: golden.methods_bytes.clone(),
            },
        ],
        &key,
    )
    .unwrap();

    let decoded = decode_and_decrypt_container(&encoded, &key).unwrap();
    assert_eq!(decoded.header.section_count, 3);
    assert_eq!(decoded.header.base_nonce, base_nonce);

    let isa_sec = decoded.find_section(isa::section::VMP_ISA).unwrap();
    let decoded_perm =
        OpcodePermutation::from_decode_table(isa_sec.plaintext.clone().try_into().unwrap()).unwrap();
    assert_eq!(decoded_perm, golden.permutation);

    let pools_sec = decoded.find_section(isa::section::VMP_POOLS).unwrap();
    assert_eq!(pools_sec.plaintext, golden.pools_bytes);

    let methods_sec = decoded.find_section(isa::section::VMP_METHODS).unwrap();
    assert_eq!(methods_sec.plaintext, golden.methods_bytes);
}
