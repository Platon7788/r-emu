//! Code pages as Windows 11 26300 answers them, all 65,536 characters asked.
//! Generated; `code_pages_are_the_hosts` compares them with the host again.

pub(super) struct CodePage {
    pub number: u32,
    /// What bytes `0x80..` are.
    pub high: &'static str,
    /// Characters without a byte of their own that get a similar one's.
    pub similar: &'static str,
    /// The bytes they get.
    pub bytes: &'static [u8],
}

pub(super) static PAGES: [CodePage; 4] = [
    CodePage {
        number: 437,
        high: "\
            ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥\u{20a7}ƒáíóúñÑªº¿\u{2310}¬½¼¡«»\u{2591}\u{2592}\
            \u{2593}\u{2502}\u{2524}\u{2561}\u{2562}\u{2556}\u{2555}\u{2563}\u{2551}\u{2557}\
            \u{255d}\u{255c}\u{255b}\u{2510}\u{2514}\u{2534}\u{252c}\u{251c}\u{2500}\u{253c}\
            \u{255e}\u{255f}\u{255a}\u{2554}\u{2569}\u{2566}\u{2560}\u{2550}\u{256c}\u{2567}\
            \u{2568}\u{2564}\u{2565}\u{2559}\u{2558}\u{2552}\u{2553}\u{256b}\u{256a}\u{2518}\
            \u{250c}\u{2588}\u{2584}\u{258c}\u{2590}\u{2580}αßΓπΣσµτΦΘΩδ\u{221e}φε\u{2229}\
            \u{2261}±\u{2265}\u{2264}\u{2320}\u{2321}÷\u{2248}°\u{2219}·\u{221a}\u{207f}²\
            \u{25a0}\u{a0}\
            ",
        similar: "\
            ¤¦§¨©\u{ad}®¯³´¶¸¹¾ÀÁÂÃÈÊËÌÍÎÏÐÒÓÔÕ×ØÙÚÛÝÞãðõøýþĀāĂăĄąĆćĈĉĊċČčĎďĐđĒēĔĕĖėĘęĚěĜĝĞğ\
            ĠġĢģĤĥĦħĨĩĪīĬĭĮįİıĴĵĶķĹĺĻļĽľŁłŃńŅņŇňŌōŎŏŐőŒœŔŕŖŗŘřŚśŜŝŞşŠšŢţŤťŦŧŨũŪūŬŭŮůŰűŲųŴŵŶŷ\
            ŸŹźŻżŽžƀƉƑƗƚƟƠơƩƫƮƯưƶǀǃǍǎǏǐǑǒǓǔǕǖǗǘǙǚǛǜǞǟǤǥǦǧǨǩǪǫǬǭǰ\u{261}\u{278}\u{2b9}\u{2ba}\
            \u{2bc}\u{2c4}\u{2c6}\u{2c8}\u{2c9}\u{2ca}\u{2cb}\u{2cd}\u{2da}\u{2dc}\u{300}\
            \u{301}\u{302}\u{303}\u{304}\u{308}\u{30a}\u{30e}\u{327}\u{331}\u{332}\u{37e}ΑΔΕ\
            ΠΤβμһ\u{589}\u{66a}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\
            \u{2007}\u{2008}\u{2009}\u{200a}\u{2010}\u{2011}\u{2012}\u{2013}\u{2014}\u{2015}\
            \u{2017}\u{2018}\u{2019}\u{201a}\u{201b}\u{201c}\u{201d}\u{201e}\u{201f}\u{2020}\
            \u{2021}\u{2022}\u{2024}\u{2026}\u{202f}\u{2030}\u{2032}\u{2033}\u{2035}\u{2036}\
            \u{2039}\u{203a}\u{203c}\u{2044}\u{2070}\u{2074}\u{2075}\u{2076}\u{2077}\u{2078}\
            \u{2080}\u{2081}\u{2082}\u{2083}\u{2084}\u{2085}\u{2086}\u{2087}\u{2088}\u{2089}\
            \u{20a4}\u{20dd}\u{2102}\u{2107}\u{210a}\u{210b}\u{210c}\u{210d}\u{210e}\u{2110}\
            \u{2111}\u{2112}\u{2113}\u{2115}\u{2118}\u{2119}\u{211a}\u{211b}\u{211c}\u{211d}\
            \u{2122}\u{2124}\u{2126}\u{2128}\u{212a}\u{212b}\u{212c}\u{212d}\u{212e}\u{212f}\
            \u{2130}\u{2131}\u{2133}\u{2134}\u{2190}\u{2191}\u{2192}\u{2193}\u{2194}\u{2195}\
            \u{21a8}\u{2205}\u{2211}\u{2212}\u{2213}\u{2215}\u{2216}\u{2217}\u{2218}\u{221f}\
            \u{2223}\u{2236}\u{223c}\u{226a}\u{226b}\u{22c5}\u{2302}\u{2303}\u{2329}\u{232a}\
            \u{25ac}\u{25b2}\u{25ba}\u{25bc}\u{25c4}\u{25cb}\u{25d8}\u{25d9}\u{263a}\u{263b}\
            \u{263c}\u{2640}\u{2642}\u{2660}\u{2663}\u{2665}\u{2666}\u{266a}\u{266b}\u{2713}\
            \u{2758}\u{3000}\u{3007}\u{3008}\u{3009}\u{300a}\u{300b}\u{301a}\u{301b}\u{30fb}\
            \u{ff01}\u{ff02}\u{ff03}\u{ff04}\u{ff05}\u{ff06}\u{ff07}\u{ff08}\u{ff09}\u{ff0a}\
            \u{ff0b}\u{ff0c}\u{ff0d}\u{ff0e}\u{ff0f}\u{ff10}\u{ff11}\u{ff12}\u{ff13}\u{ff14}\
            \u{ff15}\u{ff16}\u{ff17}\u{ff18}\u{ff19}\u{ff1a}\u{ff1b}\u{ff1c}\u{ff1d}\u{ff1e}\
            \u{ff20}\u{ff21}\u{ff22}\u{ff23}\u{ff24}\u{ff25}\u{ff26}\u{ff27}\u{ff28}\u{ff29}\
            \u{ff2a}\u{ff2b}\u{ff2c}\u{ff2d}\u{ff2e}\u{ff2f}\u{ff30}\u{ff31}\u{ff32}\u{ff33}\
            \u{ff34}\u{ff35}\u{ff36}\u{ff37}\u{ff38}\u{ff39}\u{ff3a}\u{ff3b}\u{ff3c}\u{ff3d}\
            \u{ff3e}\u{ff3f}\u{ff40}\u{ff41}\u{ff42}\u{ff43}\u{ff44}\u{ff45}\u{ff46}\u{ff47}\
            \u{ff48}\u{ff49}\u{ff4a}\u{ff4b}\u{ff4c}\u{ff4d}\u{ff4e}\u{ff4f}\u{ff50}\u{ff51}\
            \u{ff52}\u{ff53}\u{ff54}\u{ff55}\u{ff56}\u{ff57}\u{ff58}\u{ff59}\u{ff5a}\u{ff5b}\
            \u{ff5c}\u{ff5d}\u{ff5e}\
            ",
        bytes: b"\
            \x0f\xdd\x15\x22c-r_3'\x14,1_AAAAEEEIIIIDOOOOxOUUUY_adooy_AaAaAaCcCcCcCcDdDdEeEe\
            EeEeEeGgGgGgGgHhHhIiIiIiIiIiJjKkLlLlLlLlNnNnNnOoOoOoOoRrRrRrSsSsSsSsTtTtTtUuUuUu\
            UuUuUuWwYyYZzZzZzbD\x9fIlOOo\xe4tTUuz|!AaIiOoUuUuUuUuUuAaGgGgKkOoOojg\xed'\x22'^\
            ^'\xc4'`_\xf8~`'^~\xc4\x22\xf8\x22,__;\xe0\xeb\xee\xe3\xe7\xe1\xe6h:%\x20\x20\
            \x20\x20\x20\x20\x20\xff\x20\x20\x20------_`','\x22\x22,\x22+\xd8\x07\xfa.\xff%'\
            \x22`\x22<>\x13/\xf8456780123456789\x9c\x09CEgHHHhIILlNPPQRRRTZ\xeaZK\x8fBCeeEFM\
            o\x1b\x18\x1a\x19\x1d\x12\x17\xed\xe4-\xf1/\x5c*\xf8\x1c|:~\xae\xaf\xfa\x7f^<>\
            \x16\x1e\x10\x1f\x11\x09\x08\x0a\x01\x02\x0f\x0c\x0b\x06\x05\x03\x04\x0d\x0e\xfb\
            |\x20\x09<>\xae\xaf[]\xfa!\x22#$%&'()*+,-./0123456789:;<=>@ABCDEFGHIJKLMNOPQRSTU\
            VWXYZ[\x5c]^_`abcdefghijklmnopqrstuvwxyz{|}~\
            ",
    },
    CodePage {
        number: 866,
        high: "\
            АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмноп\u{2591}\u{2592}\u{2593}\u{2502}\
            \u{2524}\u{2561}\u{2562}\u{2556}\u{2555}\u{2563}\u{2551}\u{2557}\u{255d}\u{255c}\
            \u{255b}\u{2510}\u{2514}\u{2534}\u{252c}\u{251c}\u{2500}\u{253c}\u{255e}\u{255f}\
            \u{255a}\u{2554}\u{2569}\u{2566}\u{2560}\u{2550}\u{256c}\u{2567}\u{2568}\u{2564}\
            \u{2565}\u{2559}\u{2558}\u{2552}\u{2553}\u{256b}\u{256a}\u{2518}\u{250c}\u{2588}\
            \u{2584}\u{258c}\u{2590}\u{2580}рстуфхцчшщъыьэюяЁёЄєЇїЎў°\u{2219}·\u{221a}\
            \u{2116}¤\u{25a0}\u{a0}\
            ",
        similar: "\
            ¦§©«¬\u{ad}®±µ¶»ÀÁÂÃÄÅÇÈÉÊËÌÍÎÏÑÒÓÔÕÖØÙÚÛÜÝàáâãäåçèéêëìíîïñòóôõöøùúûüýÿĀāĂăĄąĆćĈ\
            ĉĊċČčĎďĐđĒēĔĕĖėĘęĚěĜĝĞğĠġĢģĤĥĦħĨĩĪīĬĭĮįİĴĵĶķĹĺĻļĽľŁłŃńŅņŇňŌōŎŏŐőŔŕŖŗŘřŚśŜŝŞşŠšŢţ\
            ŤťŦŧŨũŪūŬŭŮůŰűŲųŴŵŶŷŸŹźŻżŽžƀƗƚƟƠơƫƮƯưǍǎǏǐǑǒǓǔǕǖǗǘǙǚǛǜǞǟǤǥǦǧǨǩǪǫǬǭǰ\u{2000}\
            \u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\
            \u{2010}\u{2011}\u{2012}\u{2013}\u{2014}\u{2015}\u{2018}\u{2019}\u{201a}\u{201b}\
            \u{201c}\u{201d}\u{201e}\u{201f}\u{2020}\u{2021}\u{2022}\u{2024}\u{2026}\u{202f}\
            \u{2030}\u{2032}\u{2033}\u{2035}\u{2036}\u{2039}\u{203a}\u{203c}\u{2044}\u{2122}\
            \u{2190}\u{2191}\u{2192}\u{2193}\u{2194}\u{2195}\u{21a8}\u{221f}\u{2236}\u{2302}\
            \u{25ac}\u{25b2}\u{25ba}\u{25bc}\u{25c4}\u{25cb}\u{25d8}\u{25d9}\u{263a}\u{263b}\
            \u{263c}\u{2640}\u{2642}\u{2660}\u{2663}\u{2665}\u{2666}\u{266a}\u{266b}\u{ff01}\
            \u{ff02}\u{ff03}\u{ff04}\u{ff05}\u{ff06}\u{ff07}\u{ff08}\u{ff09}\u{ff0a}\u{ff0b}\
            \u{ff0c}\u{ff0d}\u{ff0e}\u{ff0f}\u{ff10}\u{ff11}\u{ff12}\u{ff13}\u{ff14}\u{ff15}\
            \u{ff16}\u{ff17}\u{ff18}\u{ff19}\u{ff1a}\u{ff1b}\u{ff1c}\u{ff1d}\u{ff1e}\u{ff20}\
            \u{ff21}\u{ff22}\u{ff23}\u{ff24}\u{ff25}\u{ff26}\u{ff27}\u{ff28}\u{ff29}\u{ff2a}\
            \u{ff2b}\u{ff2c}\u{ff2d}\u{ff2e}\u{ff2f}\u{ff30}\u{ff31}\u{ff32}\u{ff33}\u{ff34}\
            \u{ff35}\u{ff36}\u{ff37}\u{ff38}\u{ff39}\u{ff3a}\u{ff3b}\u{ff3c}\u{ff3d}\u{ff3e}\
            \u{ff3f}\u{ff40}\u{ff41}\u{ff42}\u{ff43}\u{ff44}\u{ff45}\u{ff46}\u{ff47}\u{ff48}\
            \u{ff49}\u{ff4a}\u{ff4b}\u{ff4c}\u{ff4d}\u{ff4e}\u{ff4f}\u{ff50}\u{ff51}\u{ff52}\
            \u{ff53}\u{ff54}\u{ff55}\u{ff56}\u{ff57}\u{ff58}\u{ff59}\u{ff5a}\u{ff5b}\u{ff5c}\
            \u{ff5d}\u{ff5e}\
            ",
        bytes: b"\
            \xb3\x15c<\xbf-R+\xe7\x14>AAAAAACEEEEIIIINOOOOOOUUUUYaaaaaaceeeeiiiinoooooouuuuy\
            yAaAaAaCcCcCcCcDdDdEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIJjKkLlLlLlLlNnNnNnOoOoOoRrRrRr\
            SsSsSsSsTtTtTtUuUuUuUuUuUuWwYyYZzZzZzbIlOOotTUuAaIiOoUuUuUuUuUuAaGgGgKkOoOoj\x20\
            \x20\x20\x20\x20\x20\x20\xff\x20\x20\x20------''''\x22\x22\x22\x22\xc5\xd8\x07.:\
            \xff%'\x22'\x22<>\x13/T\x1b\x18\x1a\x19\x1d\x12\x17\x1c:\x7f\x16\x1e\x10\x1f\x11\
            \x09\x08\x0a\x01\x02\x0f\x0c\x0b\x06\x05\x03\x04\x0d\x0e!\x22#$%&'()*+,-./012345\
            6789:;<=>@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\x5c]^_`abcdefghijklmnopqrstuvwxyz{|}~\
            ",
    },
    CodePage {
        number: 1251,
        high: "\
            ЂЃ\u{201a}ѓ\u{201e}\u{2026}\u{2020}\u{2021}\u{20ac}\u{2030}Љ\u{2039}ЊЌЋЏђ\
            \u{2018}\u{2019}\u{201c}\u{201d}\u{2022}\u{2013}\u{2014}\u{98}\u{2122}љ\u{203a}њ\
            ќћџ\u{a0}ЎўЈ¤Ґ¦§Ё©Є«¬\u{ad}®Ї°±Ііґµ¶·ё\u{2116}є»јЅѕїАБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫ\
            ЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя\
            ",
        similar: "\
            ÀÁÂÃÄÅÇÈÉÊËÌÍÎÏÑÒÓÔÕÖØÙÚÛÜÝàáâãäåçèéêëìíîïñòóôõöøùúûüýÿĀāĂăĄąĆćĈĉĊċČčĎďĐđĒēĔĕĖėĘ\
            ęĚěĜĝĞğĠġĢģĤĥĦħĨĩĪīĬĭĮįİĴĵĶķĹĺĻļĽľŁłŃńŅņŇňŌōŎŏŐőŔŕŖŗŘřŚśŜŝŞşŠšŢţŤťŦŧŨũŪūŬŭŮůŰűŲų\
            ŴŵŶŷŸŹźŻżŽžƀƗƚƟƠơƫƮƯưǍǎǏǐǑǒǓǔǕǖǗǘǙǚǛǜǞǟǤǥǦǧǨǩǪǫǬǭǰ\u{2000}\u{2001}\u{2002}\
            \u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2010}\u{2011}\
            \u{2012}\u{2015}\u{201b}\u{201f}\u{2024}\u{202f}\u{2032}\u{2033}\u{2035}\u{2036}\
            \u{203c}\u{2044}\u{2190}\u{2191}\u{2192}\u{2193}\u{2194}\u{2195}\u{21a8}\u{2219}\
            \u{221a}\u{221f}\u{2236}\u{2302}\u{2500}\u{2502}\u{250c}\u{2510}\u{2514}\u{2518}\
            \u{251c}\u{2524}\u{252c}\u{2534}\u{253c}\u{2550}\u{2551}\u{2552}\u{2553}\u{2554}\
            \u{2555}\u{2556}\u{2557}\u{2558}\u{2559}\u{255a}\u{255b}\u{255c}\u{255d}\u{255e}\
            \u{255f}\u{2560}\u{2561}\u{2562}\u{2563}\u{2564}\u{2565}\u{2566}\u{2567}\u{2568}\
            \u{2569}\u{256a}\u{256b}\u{256c}\u{2580}\u{2584}\u{2588}\u{258c}\u{2590}\u{2591}\
            \u{2592}\u{2593}\u{25a0}\u{25ac}\u{25b2}\u{25ba}\u{25bc}\u{25c4}\u{25cb}\u{25d8}\
            \u{25d9}\u{263a}\u{263b}\u{263c}\u{2640}\u{2642}\u{2660}\u{2663}\u{2665}\u{2666}\
            \u{266a}\u{266b}\u{ff01}\u{ff02}\u{ff03}\u{ff04}\u{ff05}\u{ff06}\u{ff07}\u{ff08}\
            \u{ff09}\u{ff0a}\u{ff0b}\u{ff0c}\u{ff0d}\u{ff0e}\u{ff0f}\u{ff10}\u{ff11}\u{ff12}\
            \u{ff13}\u{ff14}\u{ff15}\u{ff16}\u{ff17}\u{ff18}\u{ff19}\u{ff1a}\u{ff1b}\u{ff1c}\
            \u{ff1d}\u{ff1e}\u{ff20}\u{ff21}\u{ff22}\u{ff23}\u{ff24}\u{ff25}\u{ff26}\u{ff27}\
            \u{ff28}\u{ff29}\u{ff2a}\u{ff2b}\u{ff2c}\u{ff2d}\u{ff2e}\u{ff2f}\u{ff30}\u{ff31}\
            \u{ff32}\u{ff33}\u{ff34}\u{ff35}\u{ff36}\u{ff37}\u{ff38}\u{ff39}\u{ff3a}\u{ff3b}\
            \u{ff3c}\u{ff3d}\u{ff3e}\u{ff3f}\u{ff40}\u{ff41}\u{ff42}\u{ff43}\u{ff44}\u{ff45}\
            \u{ff46}\u{ff47}\u{ff48}\u{ff49}\u{ff4a}\u{ff4b}\u{ff4c}\u{ff4d}\u{ff4e}\u{ff4f}\
            \u{ff50}\u{ff51}\u{ff52}\u{ff53}\u{ff54}\u{ff55}\u{ff56}\u{ff57}\u{ff58}\u{ff59}\
            \u{ff5a}\u{ff5b}\u{ff5c}\u{ff5d}\u{ff5e}\
            ",
        bytes: b"\
            AAAAAACEEEEIIIINOOOOOOUUUUYaaaaaaceeeeiiiinoooooouuuuyyAaAaAaCcCcCcCcDdDdEeEeEeE\
            eEeGgGgGgGgHhHhIiIiIiIiIJjKkLlLlLlLlNnNnNnOoOoOoRrRrRrSsSsSsSsTtTtTtUuUuUuUuUuUu\
            WwYyYZzZzZzbIlOOotTUuAaIiOoUuUuUuUuUuAaGgGgKkOoOoj\x20\x20\x20\x20\x20\x20\x20\
            \xa0\x20\x20\x20----'\x22.\xa0'\x22'\x22!/<^>v-\xa6\xa6\x95vL:\xa6-\xa6-\xacL-++\
            T++=\xa6-\xe3\xe3\xac\xac\xacLLL---\xa6\xa6\xa6\xa6\xa6\xa6TTT\xa6\xa6\xa6+++---\
            \xa6\xa6---\xa6-^>\xa1<0\x950OO0+>\xa6\xa6\xa6\xa6dd!\x22#$%&'()*+,-./0123456789\
            :;<=>@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\x5c]^_`abcdefghijklmnopqrstuvwxyz{|}~\
            ",
    },
    CodePage {
        number: 1252,
        high: "\
            \u{20ac}\u{81}\u{201a}ƒ\u{201e}\u{2026}\u{2020}\u{2021}\u{2c6}\u{2030}Š\u{2039}Œ\
            \u{8d}Ž\u{8f}\u{90}\u{2018}\u{2019}\u{201c}\u{201d}\u{2022}\u{2013}\u{2014}\
            \u{2dc}\u{2122}š\u{203a}œ\u{9d}žŸ\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄ\
            ÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ\
            ",
        similar: "\
            ĀāĂăĄąĆćĈĉĊċČčĎďĐđĒēĔĕĖėĘęĚěĜĝĞğĠġĢģĤĥĦħĨĩĪīĬĭĮįİıĴĵĶķĹĺĻļĽľŁłŃńŅņŇňŌōŎŏŐőŔŕŖŗŘř\
            ŚśŜŝŞşŢţŤťŦŧŨũŪūŬŭŮůŰűŲųŴŵŶŷŹźŻżƀƉƑƗƚƟƠơƫƮƯưƶǀǃǍǎǏǐǑǒǓǔǕǖǗǘǙǚǛǜǞǟǤǥǦǧǨǩǪǫǬǭǰ\
            \u{261}\u{2b9}\u{2ba}\u{2bc}\u{2c4}\u{2c8}\u{2c9}\u{2ca}\u{2cb}\u{2cd}\u{2da}\
            \u{300}\u{301}\u{302}\u{303}\u{304}\u{305}\u{308}\u{30a}\u{30e}\u{327}\u{331}\
            \u{332}\u{37e}ΓΘΣΦΩαβδεμπστφһ\u{589}\u{66a}\u{2000}\u{2001}\u{2002}\u{2003}\
            \u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2010}\u{2011}\u{2012}\
            \u{2015}\u{2017}\u{201b}\u{201f}\u{2024}\u{202f}\u{2032}\u{2033}\u{2035}\u{2036}\
            \u{2044}\u{2070}\u{2074}\u{2075}\u{2076}\u{2077}\u{2078}\u{207f}\u{2080}\u{2081}\
            \u{2082}\u{2083}\u{2084}\u{2085}\u{2086}\u{2087}\u{2088}\u{2089}\u{20a1}\u{20a4}\
            \u{20a7}\u{2102}\u{2107}\u{210a}\u{210b}\u{210c}\u{210d}\u{210e}\u{2110}\u{2111}\
            \u{2112}\u{2113}\u{2115}\u{2118}\u{2119}\u{211a}\u{211b}\u{211c}\u{211d}\u{2124}\
            \u{2128}\u{212a}\u{212b}\u{212c}\u{212d}\u{212e}\u{212f}\u{2130}\u{2131}\u{2133}\
            \u{2134}\u{2205}\u{2212}\u{2213}\u{2215}\u{2216}\u{2217}\u{2218}\u{2219}\u{221a}\
            \u{221e}\u{2223}\u{2229}\u{2236}\u{223c}\u{2248}\u{2261}\u{2264}\u{2265}\u{226a}\
            \u{226b}\u{22c5}\u{2302}\u{2303}\u{2310}\u{2320}\u{2321}\u{2329}\u{232a}\u{2500}\
            \u{2502}\u{250c}\u{2510}\u{2514}\u{2518}\u{251c}\u{2524}\u{252c}\u{2534}\u{253c}\
            \u{2550}\u{2551}\u{2552}\u{2553}\u{2554}\u{2555}\u{2556}\u{2557}\u{2558}\u{2559}\
            \u{255a}\u{255b}\u{255c}\u{255d}\u{255e}\u{255f}\u{2560}\u{2561}\u{2562}\u{2563}\
            \u{2564}\u{2565}\u{2566}\u{2567}\u{2568}\u{2569}\u{256a}\u{256b}\u{256c}\u{2580}\
            \u{2584}\u{2588}\u{258c}\u{2590}\u{2591}\u{2592}\u{2593}\u{25a0}\u{263c}\u{2758}\
            \u{3000}\u{3008}\u{3009}\u{300a}\u{300b}\u{301a}\u{301b}\u{30fb}\u{ff01}\u{ff02}\
            \u{ff03}\u{ff04}\u{ff05}\u{ff06}\u{ff07}\u{ff08}\u{ff09}\u{ff0a}\u{ff0b}\u{ff0c}\
            \u{ff0d}\u{ff0e}\u{ff0f}\u{ff10}\u{ff11}\u{ff12}\u{ff13}\u{ff14}\u{ff15}\u{ff16}\
            \u{ff17}\u{ff18}\u{ff19}\u{ff1a}\u{ff1b}\u{ff1c}\u{ff1d}\u{ff1e}\u{ff20}\u{ff21}\
            \u{ff22}\u{ff23}\u{ff24}\u{ff25}\u{ff26}\u{ff27}\u{ff28}\u{ff29}\u{ff2a}\u{ff2b}\
            \u{ff2c}\u{ff2d}\u{ff2e}\u{ff2f}\u{ff30}\u{ff31}\u{ff32}\u{ff33}\u{ff34}\u{ff35}\
            \u{ff36}\u{ff37}\u{ff38}\u{ff39}\u{ff3a}\u{ff3b}\u{ff3c}\u{ff3d}\u{ff3e}\u{ff3f}\
            \u{ff40}\u{ff41}\u{ff42}\u{ff43}\u{ff44}\u{ff45}\u{ff46}\u{ff47}\u{ff48}\u{ff49}\
            \u{ff4a}\u{ff4b}\u{ff4c}\u{ff4d}\u{ff4e}\u{ff4f}\u{ff50}\u{ff51}\u{ff52}\u{ff53}\
            \u{ff54}\u{ff55}\u{ff56}\u{ff57}\u{ff58}\u{ff59}\u{ff5a}\u{ff5b}\u{ff5c}\u{ff5d}\
            \u{ff5e}\
            ",
        bytes: b"\
            AaAaAaCcCcCcCcDd\xd0dEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIiJjKkLlLlLlLlNnNnNnOoOoOoRrR\
            rRrSsSsSsTtTtTtUuUuUuUuUuUuWwYyZzZzb\xd0\x83IlOOotTUuz|!AaIiOoUuUuUuUuUuAaGgGgKk\
            OoOojg'\x22'^'\xaf\xb4`_\xb0`\xb4^~\xaf\xaf\xa8\xb0\x22\xb8__;GTSFOa\xdfde\xb5ps\
            tfh:%\x20\x20\x20\x20\x20\x20\x20\xa0\x20\x20\x20----='\x22\xb7\xa0'\x22`\x22/\
            \xb045678n0123456789\xa2\xa3PCEgHHHhIILlNPPQRRRZZK\xc5BCeeEFMo\xd8-\xb1/\x5c*\
            \xb0\xb7v8|n:~\x98===\xab\xbb\xb7\xa6^\xac()<>-\xa6+++++\xa6--+-\xa6++++++++++++\
            \xa6\xa6\xa6\xa6\xa6\xa6------+++\xaf_\xa6\xa6\xa6\xa6\xa6\xa6\xa6\xa4|\x20<>\
            \xab\xbb[]\xb7!\x22#$%&'()*+,-./0123456789:;<=>@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\x5c]\
            ^_`abcdefghijklmnopqrstuvwxyz{|}~\
            ",
    },
];
