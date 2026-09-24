//! Identity hashes — the import hash and the Authenticode digest — with the
//! signature as the oracle for the second (audit decision D10).
//!
//! # `imphash`: the VirusTotal / `pefile` convention, exactly (on a well-formed import directory)
//!
//! The import hash (Mandiant, *Tracking Malware with Import Hashing*,
//! 2014-01-23) is the MD5 of a string built from the import directory in
//! file order: one `library.function` per import, joined with `,`. The
//! normalisation every tool that prints a comparable number follows is
//! `pefile`'s `get_imphash` (VirusTotal states its imphash is "as computed
//! by pefile"), and [`imphash_string`] restates it:
//!
//! - the library name lowercased, with a final `.dll`, `.ocx` or `.sys`
//!   removed (any other extension stays);
//! - a named import is its hint/name-table name, lowercased;
//! - an ordinal import is `ordN` in decimal — **except** for `ws2_32.dll`,
//!   `wsock32.dll` and `oleaut32.dll`, whose ordinals are resolved to names
//!   from `pefile`'s `ordlookup` tables (reproduced below, 696 entries,
//!   `pefile` 2024.8.26, MIT) because those three are so often linked by
//!   ordinal that leaving them as numbers would make the hash a statement
//!   about the linker rather than the program;
//! - the import directory only — delay-load imports are not in it;
//! - the names come from the import lookup table when the descriptor has
//!   one and from the address table otherwise, as `read_pe_imports` reads
//!   them and as `pefile` does.
//!
//! An image with no import directory has no imphash (`pefile` returns the
//! empty string); an image with a directory and no imports hashes the empty
//! string. "Exactly" is a statement about the *string rule*: on a malformed
//! directory `pefile` stops at its own caps (`MAX_IMPORT_SYMBOLS`,
//! `MAX_REPEATED_SYMBOL`, `MAX_DLL_LENGTH`) and `read_pe_imports` refuses by
//! its own ceilings, so the two can answer differently — or one not at all —
//! for a table the loader would not bind either.
//!
//! There is no citable published value for a file this host has: the
//! Mandiant post's examples are malware samples, and a System32 DLL's hash
//! changes with every build. The oracle is therefore `pefile` itself, run
//! by `tests/pe_provenance_host_oracle.rs` on every System32 sample where
//! the host has it, beside an independent second implementation in the
//! test over `object`'s import walker; the external literal pin is missing
//! and the report says so.
//!
//! # `authentihash`: what Authenticode signs
//!
//! The Authenticode digest of a PE (*Windows Authenticode Portable
//! Executable Signature Format*, "Calculating the PE Image Hash") is the
//! hash of the file with three things left out: the 4-byte `CheckSum`
//! field, the 8-byte `IMAGE_DIRECTORY_ENTRY_SECURITY` slot, and the
//! attribute certificate table the slot names. The order is the file's
//! order except that sections are hashed in ascending `PointerToRawData`
//! order, and anything after the last section (the overlay) minus the
//! certificate table is hashed last:
//!
//! ```text
//!   headers[0 .. CheckSum)                       SizeOfHeaders bytes in
//!   headers[CheckSum + 4 .. security slot)       three pieces
//!   headers[security slot + 8 .. SizeOfHeaders)
//!   each section's SizeOfRawData bytes at PointerToRawData, sorted by PointerToRawData
//!   file[sum of the above .. file length - certificate table size)
//! ```
//!
//! The last line is the specification's own arithmetic and assumes the
//! certificate table is the file's tail, which is where every signing tool
//! puts it; a table somewhere else would make the hash cover part of it,
//! and that is the specification's answer too, so it is not corrected here.
//!
//! **The oracle is the signature.** A signed file carries the signer's
//! digest inside the PKCS#7 `SpcIndirectDataContent`; the host oracle
//! extracts it with `CryptQueryObject` + `CryptMsgGetParam`, requires it to
//! equal [`authentihash`]'s, and requires `WinVerifyTrust` to accept the
//! file — so the hash here excludes exactly what the signer excluded and
//! what Windows verifies. That is a relation with the world, not a second
//! statement of the specification.

use anyhow::Result;
use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::Sha256;

use crate::cancel::{Checkpoint, ReadOptions};
use crate::pe_file::{DIRECTORY_SECURITY, FileView};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, PeImport, read_pe_imports};
use crate::pe_provenance::PeProvenanceError;

/// The digest algorithms Authenticode signatures use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-1, `1.3.14.3.2.26`: what pre-2016 signatures carry.
    Sha1,
    /// SHA-256, `2.16.840.1.101.3.4.2.1`: what every current signature
    /// carries.
    Sha256,
}

/// The import hash of a mapped image: MD5 of [`imphash_string`] over
/// [`read_pe_imports`], or `None` when the image declares no import
/// directory.
pub fn imphash(image: &PeImage) -> Result<Option<[u8; 16]>> {
    if image
        .data_directory_rva(object::pe::IMAGE_DIRECTORY_ENTRY_IMPORT)
        .is_none()
    {
        return Ok(None);
    }
    let imports = read_pe_imports(image)?;
    Ok(Some(imphash_of(&imports)))
}

/// The import hash of an import list already read: MD5 of
/// [`imphash_string`]. Over an empty list this is the MD5 of the empty
/// string, `d41d8cd98f00b204e9800998ecf8427e`.
pub fn imphash_of(imports: &[PeImport]) -> [u8; 16] {
    Md5::digest(imphash_string(imports).as_bytes()).into()
}

/// The string the import hash is taken over, by the module's rule.
pub fn imphash_string(imports: &[PeImport]) -> String {
    let mut parts = Vec::with_capacity(imports.len());
    for import in imports {
        let library_lower = import.library.to_ascii_lowercase();
        let library = match library_lower.rsplit_once('.') {
            Some((stem, "dll" | "ocx" | "sys")) => stem,
            _ => library_lower.as_str(),
        };
        let function = match &import.name {
            ImportName::Named(name) => name.to_ascii_lowercase(),
            ImportName::Ordinal(ordinal) => ordinal_name(&library_lower, *ordinal),
        };
        parts.push(format!("{library}.{function}"));
    }
    parts.join(",")
}

/// `pefile`'s `ordLookup(library, ordinal, make_name=True)`, lowercased as
/// `get_imphash` lowercases every function name after the lookup.
fn ordinal_name(library_lower: &str, ordinal: u16) -> String {
    let table = match library_lower {
        "ws2_32.dll" => Some(WS2_32),
        "wsock32.dll" => Some(WSOCK32),
        "oleaut32.dll" => Some(OLEAUT32),
        _ => None,
    };
    table
        .and_then(|table| {
            table
                .binary_search_by_key(&ordinal, |&(number, _)| number)
                .ok()
                .map(|index| table[index].1.to_ascii_lowercase())
        })
        .unwrap_or_else(|| format!("ord{ordinal}"))
}

/// The Authenticode digest of `file` under `algorithm`, by the module's
/// rule.
///
/// `file` is the file's bytes; the certificate table, when declared, must
/// lie within the file, and every section's raw data must too — a
/// truncated file has no Authenticode digest (the signer hashed bytes that
/// are not there), and that is an error naming the range rather than a
/// digest of what remains.
pub fn authentihash(file: &[u8], algorithm: DigestAlgorithm) -> Result<Vec<u8>> {
    authentihash_typed(file, algorithm).map_err(anyhow::Error::from)
}

/// [`authentihash`] with its refusal typed (fix round 1, M1).
pub fn authentihash_typed(
    file: &[u8],
    algorithm: DigestAlgorithm,
) -> std::result::Result<Vec<u8>, PeProvenanceError> {
    authentihash_under(file, algorithm, &Checkpoint::never())
}

/// [`authentihash`] under `options` (task R8): the same digest, or an
/// error whose root is [`Cancelled`](crate::cancel::Cancelled) once the
/// options' probe answers `true` — the digest reads nearly every byte of
/// the file, 280 ms under SHA-256 for `msedge.dll`'s 348 MB.
pub fn authentihash_with(
    file: &[u8],
    algorithm: DigestAlgorithm,
    options: &ReadOptions,
) -> Result<Vec<u8>> {
    let checkpoint = options.checkpoint();
    let digest = authentihash_under(file, algorithm, &checkpoint).map_err(anyhow::Error::from);
    checkpoint.settle(digest)
}

/// How many bytes are hashed between two asks of a cancellable call's
/// checkpoint: 4 MiB, about 3 ms of SHA-256 on the host measured (task R8).
const HASH_CHUNK: usize = 4 << 20;

/// The body of the Authenticode doors: every piece hashed in
/// [`HASH_CHUNK`]s; once `checkpoint` says the call is cancelled, the
/// digest is not the file's and the caller settles.
fn authentihash_under(
    file: &[u8],
    algorithm: DigestAlgorithm,
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<Vec<u8>, PeProvenanceError> {
    let mut pieces = Vec::new();
    authenticode_stream(file, |piece| pieces.push(piece))?;
    let chunks = pieces
        .into_iter()
        .flat_map(|piece| piece.chunks(HASH_CHUNK))
        .take_while(|_| !checkpoint.poll());
    Ok(match algorithm {
        DigestAlgorithm::Sha1 => {
            let mut hasher = Sha1::new();
            for chunk in chunks {
                hasher.update(chunk);
            }
            hasher.finalize().to_vec()
        }
        DigestAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            for chunk in chunks {
                hasher.update(chunk);
            }
            hasher.finalize().to_vec()
        }
    })
}

/// Hand `sink` the byte ranges of `file` Authenticode hashes, in hashing
/// order.
fn authenticode_stream<'a>(
    file: &'a [u8],
    mut sink: impl FnMut(&'a [u8]),
) -> std::result::Result<(), PeProvenanceError> {
    let view = FileView::parse(file)?;
    let file_len = file.len();
    let size_of_headers = view.size_of_headers as usize;
    if size_of_headers > file_len {
        return Err(PeProvenanceError::SizeOfHeadersPastFile {
            size_of_headers,
            file_len: file_len as u64,
        });
    }
    let checksum_at = view.checksum_field_offset();
    let Some(security_at) = view.directory_slot_offset(DIRECTORY_SECURITY) else {
        return Err(PeProvenanceError::NoSecuritySlot {
            directories: view.directories.len(),
        });
    };
    if checksum_at + 4 > security_at || security_at + 8 > size_of_headers {
        return Err(PeProvenanceError::AuthenticodeHeaderLayout {
            checksum_at,
            security_at,
            size_of_headers,
        });
    }
    sink(&file[..checksum_at]);
    sink(&file[checksum_at + 4..security_at]);
    sink(&file[security_at + 8..size_of_headers]);
    let mut hashed = size_of_headers;

    let mut sections: Vec<_> = view
        .sections
        .iter()
        .filter(|section| section.raw_size != 0)
        .collect();
    sections.sort_by_key(|section| section.raw_offset);
    for (index, section) in sections.iter().enumerate() {
        let start = section.raw_offset as usize;
        let Some(end) = start
            .checked_add(section.raw_size as usize)
            .filter(|&end| end <= file_len)
        else {
            return Err(PeProvenanceError::AuthenticodeSectionPastFile {
                index,
                raw_offset: section.raw_offset,
                raw_size: section.raw_size,
                file_len: file_len as u64,
            });
        };
        sink(&file[start..end]);
        hashed += section.raw_size as usize;
    }

    let certificate_size = match view.directories.get(DIRECTORY_SECURITY).copied() {
        Some((offset, size)) if offset != 0 && size != 0 => {
            let end = (offset as usize).checked_add(size as usize);
            if end.is_none_or(|end| end > file_len) {
                return Err(PeProvenanceError::CertificateTablePastFile {
                    offset,
                    size,
                    file_len: file_len as u64,
                });
            }
            size as usize
        }
        _ => 0,
    };
    if file_len > hashed {
        let extra = (file_len - hashed).saturating_sub(certificate_size);
        sink(&file[hashed..hashed + extra]);
    }
    Ok(())
}

/// `ws2_32.dll`: 196 ordinals, pefile 2024.8.26 `ordlookup/ws2_32.py`.
const WS2_32: &[(u16, &str)] = &[
    (1, "accept"),
    (2, "bind"),
    (3, "closesocket"),
    (4, "connect"),
    (5, "getpeername"),
    (6, "getsockname"),
    (7, "getsockopt"),
    (8, "htonl"),
    (9, "htons"),
    (10, "ioctlsocket"),
    (11, "inet_addr"),
    (12, "inet_ntoa"),
    (13, "listen"),
    (14, "ntohl"),
    (15, "ntohs"),
    (16, "recv"),
    (17, "recvfrom"),
    (18, "select"),
    (19, "send"),
    (20, "sendto"),
    (21, "setsockopt"),
    (22, "shutdown"),
    (23, "socket"),
    (24, "WSApSetPostRoutine"),
    (25, "FreeAddrInfoEx"),
    (26, "FreeAddrInfoExW"),
    (27, "FreeAddrInfoW"),
    (28, "GetAddrInfoExA"),
    (29, "GetAddrInfoExCancel"),
    (30, "GetAddrInfoExOverlappedResult"),
    (31, "GetAddrInfoExW"),
    (32, "GetAddrInfoW"),
    (33, "GetHostNameW"),
    (34, "GetNameInfoW"),
    (35, "InetNtopW"),
    (36, "InetPtonW"),
    (37, "ProcessSocketNotifications"),
    (38, "SetAddrInfoExA"),
    (39, "SetAddrInfoExW"),
    (40, "WPUCompleteOverlappedRequest"),
    (41, "WPUGetProviderPathEx"),
    (42, "WSAAccept"),
    (43, "WSAAddressToStringA"),
    (44, "WSAAddressToStringW"),
    (45, "WSAAdvertiseProvider"),
    (46, "WSACloseEvent"),
    (47, "WSAConnect"),
    (48, "WSAConnectByList"),
    (49, "WSAConnectByNameA"),
    (50, "WSAConnectByNameW"),
    (51, "gethostbyaddr"),
    (52, "gethostbyname"),
    (53, "getprotobyname"),
    (54, "getprotobynumber"),
    (55, "getservbyname"),
    (56, "getservbyport"),
    (57, "gethostname"),
    (58, "WSACreateEvent"),
    (59, "WSADuplicateSocketA"),
    (60, "WSADuplicateSocketW"),
    (61, "WSAEnumNameSpaceProvidersA"),
    (62, "WSAEnumNameSpaceProvidersExA"),
    (63, "WSAEnumNameSpaceProvidersExW"),
    (64, "WSAEnumNameSpaceProvidersW"),
    (65, "WSAEnumNetworkEvents"),
    (66, "WSAEnumProtocolsA"),
    (67, "WSAEnumProtocolsW"),
    (68, "WSAEventSelect"),
    (69, "WSAGetOverlappedResult"),
    (70, "WSAGetQOSByName"),
    (71, "WSAGetServiceClassInfoA"),
    (72, "WSAGetServiceClassInfoW"),
    (73, "WSAGetServiceClassNameByClassIdA"),
    (74, "WSAGetServiceClassNameByClassIdW"),
    (75, "WSAHtonl"),
    (76, "WSAHtons"),
    (77, "WSAInstallServiceClassA"),
    (78, "WSAInstallServiceClassW"),
    (79, "WSAIoctl"),
    (80, "WSAJoinLeaf"),
    (81, "WSALookupServiceBeginA"),
    (82, "WSALookupServiceBeginW"),
    (83, "WSALookupServiceEnd"),
    (84, "WSALookupServiceNextA"),
    (85, "WSALookupServiceNextW"),
    (86, "WSANSPIoctl"),
    (87, "WSANtohl"),
    (88, "WSANtohs"),
    (89, "WSAPoll"),
    (90, "WSAProviderCompleteAsyncCall"),
    (91, "WSAProviderConfigChange"),
    (92, "WSARecv"),
    (93, "WSARecvDisconnect"),
    (94, "WSARecvFrom"),
    (95, "WSARemoveServiceClass"),
    (96, "WSAResetEvent"),
    (97, "WSASend"),
    (98, "WSASendDisconnect"),
    (99, "WSASendMsg"),
    (100, "WSASendTo"),
    (101, "WSAAsyncSelect"),
    (102, "WSAAsyncGetHostByAddr"),
    (103, "WSAAsyncGetHostByName"),
    (104, "WSAAsyncGetProtoByNumber"),
    (105, "WSAAsyncGetProtoByName"),
    (106, "WSAAsyncGetServByPort"),
    (107, "WSAAsyncGetServByName"),
    (108, "WSACancelAsyncRequest"),
    (109, "WSASetBlockingHook"),
    (110, "WSAUnhookBlockingHook"),
    (111, "WSAGetLastError"),
    (112, "WSASetLastError"),
    (113, "WSACancelBlockingCall"),
    (114, "WSAIsBlocking"),
    (115, "WSAStartup"),
    (116, "WSACleanup"),
    (117, "WSASetEvent"),
    (118, "WSASetServiceA"),
    (119, "WSASetServiceW"),
    (120, "WSASocketA"),
    (121, "WSASocketW"),
    (122, "WSAStringToAddressA"),
    (123, "WSAStringToAddressW"),
    (124, "WSAUnadvertiseProvider"),
    (125, "WSAWaitForMultipleEvents"),
    (126, "WSCDeinstallProvider"),
    (127, "WSCDeinstallProvider32"),
    (128, "WSCDeinstallProviderEx"),
    (129, "WSCEnableNSProvider"),
    (130, "WSCEnableNSProvider32"),
    (131, "WSCEnumNameSpaceProviders32"),
    (132, "WSCEnumNameSpaceProvidersEx32"),
    (133, "WSCEnumProtocols"),
    (134, "WSCEnumProtocols32"),
    (135, "WSCEnumProtocolsEx"),
    (136, "WSCGetApplicationCategory"),
    (137, "WSCGetApplicationCategoryEx"),
    (138, "WSCGetProviderInfo"),
    (139, "WSCGetProviderInfo32"),
    (140, "WSCGetProviderPath"),
    (141, "WSCGetProviderPath32"),
    (142, "WSCInstallNameSpace"),
    (143, "WSCInstallNameSpace32"),
    (144, "WSCInstallNameSpaceEx"),
    (145, "WSCInstallNameSpaceEx2"),
    (146, "WSCInstallNameSpaceEx32"),
    (147, "WSCInstallProvider"),
    (148, "WSCInstallProvider64_32"),
    (149, "WSCInstallProviderAndChains64_32"),
    (150, "WSCInstallProviderEx"),
    (151, "__WSAFDIsSet"),
    (152, "WSCSetApplicationCategory"),
    (153, "WSCSetApplicationCategoryEx"),
    (154, "WSCSetProviderInfo"),
    (155, "WSCSetProviderInfo32"),
    (156, "WSCUnInstallNameSpace"),
    (157, "WSCUnInstallNameSpace32"),
    (158, "WSCUnInstallNameSpaceEx2"),
    (159, "WSCUpdateProvider"),
    (160, "WSCUpdateProvider32"),
    (161, "WSCUpdateProviderEx"),
    (162, "WSCWriteNameSpaceOrder"),
    (163, "WSCWriteNameSpaceOrder32"),
    (164, "WSCWriteProviderOrder"),
    (165, "WSCWriteProviderOrder32"),
    (166, "WSCWriteProviderOrderEx"),
    (167, "WahCloseApcHelper"),
    (168, "WahCloseHandleHelper"),
    (169, "WahCloseNotificationHandleHelper"),
    (170, "WahCloseSocketHandle"),
    (171, "WahCloseThread"),
    (172, "WahCompleteRequest"),
    (173, "WahCreateHandleContextTable"),
    (174, "WahCreateNotificationHandle"),
    (175, "WahCreateSocketHandle"),
    (176, "WahDestroyHandleContextTable"),
    (177, "WahDisableNonIFSHandleSupport"),
    (178, "WahEnableNonIFSHandleSupport"),
    (179, "WahEnumerateHandleContexts"),
    (180, "WahInsertHandleContext"),
    (181, "WahNotifyAllProcesses"),
    (182, "WahOpenApcHelper"),
    (183, "WahOpenCurrentThread"),
    (184, "WahOpenHandleHelper"),
    (185, "WahOpenNotificationHandleHelper"),
    (186, "WahQueueUserApc"),
    (187, "WahReferenceContextByHandle"),
    (188, "WahRemoveHandleContext"),
    (189, "WahWaitForNotification"),
    (190, "WahWriteLSPEvent"),
    (191, "freeaddrinfo"),
    (192, "getaddrinfo"),
    (193, "getnameinfo"),
    (194, "inet_ntop"),
    (195, "inet_pton"),
    (500, "WEP"),
];

/// `wsock32.dll`: 75 ordinals, pefile 2024.8.26 `ordlookup/wsock32.py`.
const WSOCK32: &[(u16, &str)] = &[
    (1, "accept"),
    (2, "bind"),
    (3, "closesocket"),
    (4, "connect"),
    (5, "getpeername"),
    (6, "getsockname"),
    (7, "getsockopt"),
    (8, "htonl"),
    (9, "htons"),
    (10, "inet_addr"),
    (11, "inet_ntoa"),
    (12, "ioctlsocket"),
    (13, "listen"),
    (14, "ntohl"),
    (15, "ntohs"),
    (16, "recv"),
    (17, "recvfrom"),
    (18, "select"),
    (19, "send"),
    (20, "sendto"),
    (21, "setsockopt"),
    (22, "shutdown"),
    (23, "socket"),
    (24, "MigrateWinsockConfiguration"),
    (51, "gethostbyaddr"),
    (52, "gethostbyname"),
    (53, "getprotobyname"),
    (54, "getprotobynumber"),
    (55, "getservbyname"),
    (56, "getservbyport"),
    (57, "gethostname"),
    (101, "WSAAsyncSelect"),
    (102, "WSAAsyncGetHostByAddr"),
    (103, "WSAAsyncGetHostByName"),
    (104, "WSAAsyncGetProtoByNumber"),
    (105, "WSAAsyncGetProtoByName"),
    (106, "WSAAsyncGetServByPort"),
    (107, "WSAAsyncGetServByName"),
    (108, "WSACancelAsyncRequest"),
    (109, "WSASetBlockingHook"),
    (110, "WSAUnhookBlockingHook"),
    (111, "WSAGetLastError"),
    (112, "WSASetLastError"),
    (113, "WSACancelBlockingCall"),
    (114, "WSAIsBlocking"),
    (115, "WSAStartup"),
    (116, "WSACleanup"),
    (151, "__WSAFDIsSet"),
    (500, "WEP"),
    (1000, "WSApSetPostRoutine"),
    (1100, "inet_network"),
    (1101, "getnetbyname"),
    (1102, "rcmd"),
    (1103, "rexec"),
    (1104, "rresvport"),
    (1105, "sethostname"),
    (1106, "dn_expand"),
    (1107, "WSARecvEx"),
    (1108, "s_perror"),
    (1109, "GetAddressByNameA"),
    (1110, "GetAddressByNameW"),
    (1111, "EnumProtocolsA"),
    (1112, "EnumProtocolsW"),
    (1113, "GetTypeByNameA"),
    (1114, "GetTypeByNameW"),
    (1115, "GetNameByTypeA"),
    (1116, "GetNameByTypeW"),
    (1117, "SetServiceA"),
    (1118, "SetServiceW"),
    (1119, "GetServiceA"),
    (1120, "GetServiceW"),
    (1130, "NPLoadNameSpaces"),
    (1140, "TransmitFile"),
    (1141, "AcceptEx"),
    (1142, "GetAcceptExSockaddrs"),
];

/// `oleaut32.dll`: 425 ordinals, pefile 2024.8.26 `ordlookup/oleaut32.py`.
const OLEAUT32: &[(u16, &str)] = &[
    (2, "SysAllocString"),
    (3, "SysReAllocString"),
    (4, "SysAllocStringLen"),
    (5, "SysReAllocStringLen"),
    (6, "SysFreeString"),
    (7, "SysStringLen"),
    (8, "VariantInit"),
    (9, "VariantClear"),
    (10, "VariantCopy"),
    (11, "VariantCopyInd"),
    (12, "VariantChangeType"),
    (13, "VariantTimeToDosDateTime"),
    (14, "DosDateTimeToVariantTime"),
    (15, "SafeArrayCreate"),
    (16, "SafeArrayDestroy"),
    (17, "SafeArrayGetDim"),
    (18, "SafeArrayGetElemsize"),
    (19, "SafeArrayGetUBound"),
    (20, "SafeArrayGetLBound"),
    (21, "SafeArrayLock"),
    (22, "SafeArrayUnlock"),
    (23, "SafeArrayAccessData"),
    (24, "SafeArrayUnaccessData"),
    (25, "SafeArrayGetElement"),
    (26, "SafeArrayPutElement"),
    (27, "SafeArrayCopy"),
    (28, "DispGetParam"),
    (29, "DispGetIDsOfNames"),
    (30, "DispInvoke"),
    (31, "CreateDispTypeInfo"),
    (32, "CreateStdDispatch"),
    (33, "RegisterActiveObject"),
    (34, "RevokeActiveObject"),
    (35, "GetActiveObject"),
    (36, "SafeArrayAllocDescriptor"),
    (37, "SafeArrayAllocData"),
    (38, "SafeArrayDestroyDescriptor"),
    (39, "SafeArrayDestroyData"),
    (40, "SafeArrayRedim"),
    (41, "SafeArrayAllocDescriptorEx"),
    (42, "SafeArrayCreateEx"),
    (43, "SafeArrayCreateVectorEx"),
    (44, "SafeArraySetRecordInfo"),
    (45, "SafeArrayGetRecordInfo"),
    (46, "VarParseNumFromStr"),
    (47, "VarNumFromParseNum"),
    (48, "VarI2FromUI1"),
    (49, "VarI2FromI4"),
    (50, "VarI2FromR4"),
    (51, "VarI2FromR8"),
    (52, "VarI2FromCy"),
    (53, "VarI2FromDate"),
    (54, "VarI2FromStr"),
    (55, "VarI2FromDisp"),
    (56, "VarI2FromBool"),
    (57, "SafeArraySetIID"),
    (58, "VarI4FromUI1"),
    (59, "VarI4FromI2"),
    (60, "VarI4FromR4"),
    (61, "VarI4FromR8"),
    (62, "VarI4FromCy"),
    (63, "VarI4FromDate"),
    (64, "VarI4FromStr"),
    (65, "VarI4FromDisp"),
    (66, "VarI4FromBool"),
    (67, "SafeArrayGetIID"),
    (68, "VarR4FromUI1"),
    (69, "VarR4FromI2"),
    (70, "VarR4FromI4"),
    (71, "VarR4FromR8"),
    (72, "VarR4FromCy"),
    (73, "VarR4FromDate"),
    (74, "VarR4FromStr"),
    (75, "VarR4FromDisp"),
    (76, "VarR4FromBool"),
    (77, "SafeArrayGetVartype"),
    (78, "VarR8FromUI1"),
    (79, "VarR8FromI2"),
    (80, "VarR8FromI4"),
    (81, "VarR8FromR4"),
    (82, "VarR8FromCy"),
    (83, "VarR8FromDate"),
    (84, "VarR8FromStr"),
    (85, "VarR8FromDisp"),
    (86, "VarR8FromBool"),
    (87, "VarFormat"),
    (88, "VarDateFromUI1"),
    (89, "VarDateFromI2"),
    (90, "VarDateFromI4"),
    (91, "VarDateFromR4"),
    (92, "VarDateFromR8"),
    (93, "VarDateFromCy"),
    (94, "VarDateFromStr"),
    (95, "VarDateFromDisp"),
    (96, "VarDateFromBool"),
    (97, "VarFormatDateTime"),
    (98, "VarCyFromUI1"),
    (99, "VarCyFromI2"),
    (100, "VarCyFromI4"),
    (101, "VarCyFromR4"),
    (102, "VarCyFromR8"),
    (103, "VarCyFromDate"),
    (104, "VarCyFromStr"),
    (105, "VarCyFromDisp"),
    (106, "VarCyFromBool"),
    (107, "VarFormatNumber"),
    (108, "VarBstrFromUI1"),
    (109, "VarBstrFromI2"),
    (110, "VarBstrFromI4"),
    (111, "VarBstrFromR4"),
    (112, "VarBstrFromR8"),
    (113, "VarBstrFromCy"),
    (114, "VarBstrFromDate"),
    (115, "VarBstrFromDisp"),
    (116, "VarBstrFromBool"),
    (117, "VarFormatPercent"),
    (118, "VarBoolFromUI1"),
    (119, "VarBoolFromI2"),
    (120, "VarBoolFromI4"),
    (121, "VarBoolFromR4"),
    (122, "VarBoolFromR8"),
    (123, "VarBoolFromDate"),
    (124, "VarBoolFromCy"),
    (125, "VarBoolFromStr"),
    (126, "VarBoolFromDisp"),
    (127, "VarFormatCurrency"),
    (128, "VarWeekdayName"),
    (129, "VarMonthName"),
    (130, "VarUI1FromI2"),
    (131, "VarUI1FromI4"),
    (132, "VarUI1FromR4"),
    (133, "VarUI1FromR8"),
    (134, "VarUI1FromCy"),
    (135, "VarUI1FromDate"),
    (136, "VarUI1FromStr"),
    (137, "VarUI1FromDisp"),
    (138, "VarUI1FromBool"),
    (139, "VarFormatFromTokens"),
    (140, "VarTokenizeFormatString"),
    (141, "VarAdd"),
    (142, "VarAnd"),
    (143, "VarDiv"),
    (144, "BSTR_UserFree64"),
    (145, "BSTR_UserMarshal64"),
    (146, "DispCallFunc"),
    (147, "VariantChangeTypeEx"),
    (148, "SafeArrayPtrOfIndex"),
    (149, "SysStringByteLen"),
    (150, "SysAllocStringByteLen"),
    (151, "BSTR_UserSize64"),
    (152, "VarEqv"),
    (153, "VarIdiv"),
    (154, "VarImp"),
    (155, "VarMod"),
    (156, "VarMul"),
    (157, "VarOr"),
    (158, "VarPow"),
    (159, "VarSub"),
    (160, "CreateTypeLib"),
    (161, "LoadTypeLib"),
    (162, "LoadRegTypeLib"),
    (163, "RegisterTypeLib"),
    (164, "QueryPathOfRegTypeLib"),
    (165, "LHashValOfNameSys"),
    (166, "LHashValOfNameSysA"),
    (167, "VarXor"),
    (168, "VarAbs"),
    (169, "VarFix"),
    (170, "OaBuildVersion"),
    (171, "ClearCustData"),
    (172, "VarInt"),
    (173, "VarNeg"),
    (174, "VarNot"),
    (175, "VarRound"),
    (176, "VarCmp"),
    (177, "VarDecAdd"),
    (178, "VarDecDiv"),
    (179, "VarDecMul"),
    (180, "CreateTypeLib2"),
    (181, "VarDecSub"),
    (182, "VarDecAbs"),
    (183, "LoadTypeLibEx"),
    (184, "SystemTimeToVariantTime"),
    (185, "VariantTimeToSystemTime"),
    (186, "UnRegisterTypeLib"),
    (187, "VarDecFix"),
    (188, "VarDecInt"),
    (189, "VarDecNeg"),
    (190, "VarDecFromUI1"),
    (191, "VarDecFromI2"),
    (192, "VarDecFromI4"),
    (193, "VarDecFromR4"),
    (194, "VarDecFromR8"),
    (195, "VarDecFromDate"),
    (196, "VarDecFromCy"),
    (197, "VarDecFromStr"),
    (198, "VarDecFromDisp"),
    (199, "VarDecFromBool"),
    (200, "GetErrorInfo"),
    (201, "SetErrorInfo"),
    (202, "CreateErrorInfo"),
    (203, "VarDecRound"),
    (204, "VarDecCmp"),
    (205, "VarI2FromI1"),
    (206, "VarI2FromUI2"),
    (207, "VarI2FromUI4"),
    (208, "VarI2FromDec"),
    (209, "VarI4FromI1"),
    (210, "VarI4FromUI2"),
    (211, "VarI4FromUI4"),
    (212, "VarI4FromDec"),
    (213, "VarR4FromI1"),
    (214, "VarR4FromUI2"),
    (215, "VarR4FromUI4"),
    (216, "VarR4FromDec"),
    (217, "VarR8FromI1"),
    (218, "VarR8FromUI2"),
    (219, "VarR8FromUI4"),
    (220, "VarR8FromDec"),
    (221, "VarDateFromI1"),
    (222, "VarDateFromUI2"),
    (223, "VarDateFromUI4"),
    (224, "VarDateFromDec"),
    (225, "VarCyFromI1"),
    (226, "VarCyFromUI2"),
    (227, "VarCyFromUI4"),
    (228, "VarCyFromDec"),
    (229, "VarBstrFromI1"),
    (230, "VarBstrFromUI2"),
    (231, "VarBstrFromUI4"),
    (232, "VarBstrFromDec"),
    (233, "VarBoolFromI1"),
    (234, "VarBoolFromUI2"),
    (235, "VarBoolFromUI4"),
    (236, "VarBoolFromDec"),
    (237, "VarUI1FromI1"),
    (238, "VarUI1FromUI2"),
    (239, "VarUI1FromUI4"),
    (240, "VarUI1FromDec"),
    (241, "VarDecFromI1"),
    (242, "VarDecFromUI2"),
    (243, "VarDecFromUI4"),
    (244, "VarI1FromUI1"),
    (245, "VarI1FromI2"),
    (246, "VarI1FromI4"),
    (247, "VarI1FromR4"),
    (248, "VarI1FromR8"),
    (249, "VarI1FromDate"),
    (250, "VarI1FromCy"),
    (251, "VarI1FromStr"),
    (252, "VarI1FromDisp"),
    (253, "VarI1FromBool"),
    (254, "VarI1FromUI2"),
    (255, "VarI1FromUI4"),
    (256, "VarI1FromDec"),
    (257, "VarUI2FromUI1"),
    (258, "VarUI2FromI2"),
    (259, "VarUI2FromI4"),
    (260, "VarUI2FromR4"),
    (261, "VarUI2FromR8"),
    (262, "VarUI2FromDate"),
    (263, "VarUI2FromCy"),
    (264, "VarUI2FromStr"),
    (265, "VarUI2FromDisp"),
    (266, "VarUI2FromBool"),
    (267, "VarUI2FromI1"),
    (268, "VarUI2FromUI4"),
    (269, "VarUI2FromDec"),
    (270, "VarUI4FromUI1"),
    (271, "VarUI4FromI2"),
    (272, "VarUI4FromI4"),
    (273, "VarUI4FromR4"),
    (274, "VarUI4FromR8"),
    (275, "VarUI4FromDate"),
    (276, "VarUI4FromCy"),
    (277, "VarUI4FromStr"),
    (278, "VarUI4FromDisp"),
    (279, "VarUI4FromBool"),
    (280, "VarUI4FromI1"),
    (281, "VarUI4FromUI2"),
    (282, "VarUI4FromDec"),
    (283, "BSTR_UserSize"),
    (284, "BSTR_UserMarshal"),
    (285, "BSTR_UserUnmarshal"),
    (286, "BSTR_UserFree"),
    (287, "VARIANT_UserSize"),
    (288, "VARIANT_UserMarshal"),
    (289, "VARIANT_UserUnmarshal"),
    (290, "VARIANT_UserFree"),
    (291, "LPSAFEARRAY_UserSize"),
    (292, "LPSAFEARRAY_UserMarshal"),
    (293, "LPSAFEARRAY_UserUnmarshal"),
    (294, "LPSAFEARRAY_UserFree"),
    (295, "LPSAFEARRAY_Size"),
    (296, "LPSAFEARRAY_Marshal"),
    (297, "LPSAFEARRAY_Unmarshal"),
    (298, "VarDecCmpR8"),
    (299, "VarCyAdd"),
    (300, "BSTR_UserUnmarshal64"),
    (301, "DllCanUnloadNow"),
    (302, "DllGetClassObject"),
    (303, "VarCyMul"),
    (304, "VarCyMulI4"),
    (305, "VarCySub"),
    (306, "VarCyAbs"),
    (307, "VarCyFix"),
    (308, "VarCyInt"),
    (309, "VarCyNeg"),
    (310, "VarCyRound"),
    (311, "VarCyCmp"),
    (312, "VarCyCmpR8"),
    (313, "VarBstrCat"),
    (314, "VarBstrCmp"),
    (315, "VarR8Pow"),
    (316, "VarR4CmpR8"),
    (317, "VarR8Round"),
    (318, "VarCat"),
    (319, "VarDateFromUdateEx"),
    (320, "DllRegisterServer"),
    (321, "DllUnregisterServer"),
    (322, "GetRecordInfoFromGuids"),
    (323, "GetRecordInfoFromTypeInfo"),
    (324, "LPSAFEARRAY_UserFree64"),
    (325, "SetVarConversionLocaleSetting"),
    (326, "GetVarConversionLocaleSetting"),
    (327, "SetOaNoCache"),
    (328, "LPSAFEARRAY_UserMarshal64"),
    (329, "VarCyMulI8"),
    (330, "VarDateFromUdate"),
    (331, "VarUdateFromDate"),
    (332, "GetAltMonthNames"),
    (333, "VarI8FromUI1"),
    (334, "VarI8FromI2"),
    (335, "VarI8FromR4"),
    (336, "VarI8FromR8"),
    (337, "VarI8FromCy"),
    (338, "VarI8FromDate"),
    (339, "VarI8FromStr"),
    (340, "VarI8FromDisp"),
    (341, "VarI8FromBool"),
    (342, "VarI8FromI1"),
    (343, "VarI8FromUI2"),
    (344, "VarI8FromUI4"),
    (345, "VarI8FromDec"),
    (346, "VarI2FromI8"),
    (347, "VarI2FromUI8"),
    (348, "VarI4FromI8"),
    (349, "VarI4FromUI8"),
    (350, "LPSAFEARRAY_UserSize64"),
    (351, "LPSAFEARRAY_UserUnmarshal64"),
    (352, "OACreateTypeLib2"),
    (353, "SafeArrayAddRef"),
    (354, "SafeArrayReleaseData"),
    (355, "SafeArrayReleaseDescriptor"),
    (356, "SysAddRefString"),
    (357, "SysReleaseString"),
    (358, "VARIANT_UserFree64"),
    (359, "VARIANT_UserMarshal64"),
    (360, "VarR4FromI8"),
    (361, "VarR4FromUI8"),
    (362, "VarR8FromI8"),
    (363, "VarR8FromUI8"),
    (364, "VarDateFromI8"),
    (365, "VarDateFromUI8"),
    (366, "VarCyFromI8"),
    (367, "VarCyFromUI8"),
    (368, "VarBstrFromI8"),
    (369, "VarBstrFromUI8"),
    (370, "VarBoolFromI8"),
    (371, "VarBoolFromUI8"),
    (372, "VarUI1FromI8"),
    (373, "VarUI1FromUI8"),
    (374, "VarDecFromI8"),
    (375, "VarDecFromUI8"),
    (376, "VarI1FromI8"),
    (377, "VarI1FromUI8"),
    (378, "VarUI2FromI8"),
    (379, "VarUI2FromUI8"),
    (380, "VARIANT_UserSize64"),
    (381, "VARIANT_UserUnmarshal64"),
    (401, "OleLoadPictureEx"),
    (402, "OleLoadPictureFileEx"),
    (411, "SafeArrayCreateVector"),
    (412, "SafeArrayCopyData"),
    (413, "VectorFromBstr"),
    (414, "BstrFromVector"),
    (415, "OleIconToCursor"),
    (416, "OleCreatePropertyFrameIndirect"),
    (417, "OleCreatePropertyFrame"),
    (418, "OleLoadPicture"),
    (419, "OleCreatePictureIndirect"),
    (420, "OleCreateFontIndirect"),
    (421, "OleTranslateColor"),
    (422, "OleLoadPictureFile"),
    (423, "OleSavePictureFile"),
    (424, "OleLoadPicturePath"),
    (425, "VarUI4FromI8"),
    (426, "VarUI4FromUI8"),
    (427, "VarI8FromUI8"),
    (428, "VarUI8FromI8"),
    (429, "VarUI8FromUI1"),
    (430, "VarUI8FromI2"),
    (431, "VarUI8FromR4"),
    (432, "VarUI8FromR8"),
    (433, "VarUI8FromCy"),
    (434, "VarUI8FromDate"),
    (435, "VarUI8FromStr"),
    (436, "VarUI8FromDisp"),
    (437, "VarUI8FromBool"),
    (438, "VarUI8FromI1"),
    (439, "VarUI8FromUI2"),
    (440, "VarUI8FromUI4"),
    (441, "VarUI8FromDec"),
    (442, "RegisterTypeLibForUser"),
    (443, "UnRegisterTypeLibForUser"),
    (444, "OaEnablePerUserTLibRegistration"),
    (445, "HWND_UserFree"),
    (446, "HWND_UserMarshal"),
    (447, "HWND_UserSize"),
    (448, "HWND_UserUnmarshal"),
    (449, "HWND_UserFree64"),
    (450, "HWND_UserMarshal64"),
    (451, "HWND_UserSize64"),
    (452, "HWND_UserUnmarshal64"),
    (500, "OACleanup"),
];
#[cfg(test)]
mod tests {
    use super::*;

    fn import(library: &str, name: ImportName) -> PeImport {
        PeImport {
            library: library.to_string(),
            name,
            iat_rva: 0,
        }
    }

    /// The normalisation rule, case by case, against a string written by
    /// hand from `pefile`'s `get_imphash`.
    #[test]
    fn the_imphash_string_is_pefile_s() {
        let imports = [
            import("KERNEL32.dll", ImportName::Named("GetProcAddress".into())),
            import("User32.DLL", ImportName::Named("MessageBoxW".into())),
            import(
                "api-ms-win-core-heap-l1-1-0.dll",
                ImportName::Named("HeapAlloc".into()),
            ),
            import("mfc42.ocx", ImportName::Ordinal(1234)),
            import("ntoskrnl.exe", ImportName::Named("ExAllocatePool".into())),
            import("WS2_32.dll", ImportName::Ordinal(1)),
            import("ws2_32.dll", ImportName::Ordinal(9999)),
            import("OLEAUT32.dll", ImportName::Ordinal(2)),
            import("wsock32.dll", ImportName::Ordinal(1)),
        ];
        assert_eq!(
            imphash_string(&imports),
            "kernel32.getprocaddress,user32.messageboxw,api-ms-win-core-heap-l1-1-0.heapalloc,mfc42.ord1234,ntoskrnl.exe.exallocatepool,ws2_32.accept,ws2_32.ord9999,oleaut32.sysallocstring,wsock32.accept"
        );
    }

    /// MD5 of the empty string: the one published value this convention
    /// has (RFC 1321's test suite), for an import list with nothing in it.
    #[test]
    fn an_empty_import_list_hashes_the_empty_string() {
        assert_eq!(
            imphash_of(&[]),
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ]
        );
    }

    /// The tables are sorted, or the binary search above answers wrongly
    /// for some ordinal in silence.
    #[test]
    fn the_ordinal_tables_are_sorted_and_named() {
        for (name, table) in [
            ("ws2_32", WS2_32),
            ("wsock32", WSOCK32),
            ("oleaut32", OLEAUT32),
        ] {
            assert!(
                table.windows(2).all(|pair| pair[0].0 < pair[1].0),
                "{name}'s table is not strictly ascending by ordinal"
            );
            assert!(
                table.iter().all(|(_, symbol)| !symbol.is_empty()
                    && symbol.chars().all(|c| c.is_ascii_graphic())),
                "{name}'s table holds an empty or non-graphic name"
            );
        }
        assert_eq!(WS2_32.len() + WSOCK32.len() + OLEAUT32.len(), 696);
    }

    #[test]
    fn a_non_pe_has_no_authentihash() {
        assert!(authentihash(b"MZ but not a PE", DigestAlgorithm::Sha256).is_err());
    }
}
