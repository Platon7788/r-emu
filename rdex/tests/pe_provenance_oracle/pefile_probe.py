"""The pefile leg of rdex/tests/pe_provenance_host_oracle.rs.

For every path on the command line, print one tab-separated line with what
pefile (https://github.com/erocarrera/pefile, the reference implementation
of the VirusTotal imphash and rich-header-hash conventions) computes:

  path
  imphash         pe.get_imphash()                  '' when there is no import directory
  rich_key        parse_rich_header()['checksum']   the XOR key (pefile's name for it), decimal; '-' when none
  rich_values     parse_rich_header()['values']     comp_id,count,comp_id,count,... decimal; '-' when none
  rich_hash       pe.get_rich_header_hash()         MD5 hex of the cleartext block from 0x80; '-' when none
  checksum        pe.generate_checksum()            the PE header checksum by pefile's rule, decimal
  checksum_field  pe.OPTIONAL_HEADER.CheckSum       decimal
  pefile version

The oracle compares each with rdex's reader. Run by the test, never by
hand; a host without pefile is a named skip there.
"""

import sys

import pefile

for path in sys.argv[1:]:
    # A full load: get_rich_header_hash reads RICH_HEADER, which only
    # full_load() sets (fast_load leaves it unset and the hash empty).
    pe = pefile.PE(path)
    rich = pe.parse_rich_header()
    fields = [
        path,
        pe.get_imphash(),
        str(rich["checksum"]) if rich else "-",
        ",".join(str(v) for v in rich["values"]) if rich else "-",
        pe.get_rich_header_hash() if rich else "-",
        str(pe.generate_checksum()),
        str(pe.OPTIONAL_HEADER.CheckSum),
        pefile.__version__,
    ]
    print("\t".join(fields))
