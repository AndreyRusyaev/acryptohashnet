using NUnit.Framework;

namespace acryptohashnet.UnitTests;

/// <summary>
/// Tiger hashes validated against the official NESSIE test vectors
/// (test-vectors-nessie-format.dat).
/// </summary>
[TestFixture]
public class TigerNessieTests
{
    // Set 1, vector #0: message="" (empty string)
    [TestCase("", "3293ac630c13f0245f92bbb1766e16167a4e58492dde73f3")]
    // Set 1, vector #1: message="a"
    [TestCase("a", "77befbef2e7ef8ab2ec8f93bf587a7fc613e247f5f247809")]
    // Set 1, vector #2: message="abc"
    [TestCase("abc", "2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93")]
    // Set 1, vector #3: message="message digest"
    [TestCase("message digest", "d981f8cb78201a950dcf3048751e441c517fca1aa55a29f6")]
    // Set 1, vector #4: message="abcdefghijklmnopqrstuvwxyz"
    [TestCase("abcdefghijklmnopqrstuvwxyz", "1714a472eee57d30040412bfcc55032a0b11602ff37beee9")]
    // Set 1, vector #5: message="abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    [TestCase("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "0f7bf9a19b9c58f2b7610df7e84f0ac3a71c631e7b53f78e")]
    // Set 1, vector #6: message="A...Za...z0...9" (ranges expanded)
    [TestCase("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "8dcea680a17583ee502ba38a3c368651890ffbccdc49a8cc")]
    // Set 1, vector #7: message=8 times "1234567890"
    [TestCase("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "1c14795529fd9f207a958f84c52f11e887fa0cabdfd91bfd")]
    [Test]
    public void Set1_Strings(string input, string expected)
    {
        Assert.That(
            new Tiger().ComputeHash(input.GetUtf8Bytes()).ToHexString(),
            Is.EqualTo(expected));
    }

    // Set 1, vector #8: message=1 million times "a"
    [Test]
    public void Set1_MillionTimesA()
    {
        string input = new string('a', 1_000_000);

        Assert.That(
            new Tiger().ComputeHash(input.GetUtf8Bytes()).ToHexString(),
            Is.EqualTo("6db0e2729cbead93d715c6a7d36302e9b3cee0d2bc314b41"));
    }

    // Set 2 defines 1024 vectors, but only the 128 whose zero-bit count is a
    // multiple of 8 have a byte-array representation; the remaining 896 are not
    // covered here.
    // Set 2, vector #0: message = 0 zero bits
    [TestCase(0, "3293ac630c13f0245f92bbb1766e16167a4e58492dde73f3")]
    // Set 2, vector #8: message = 8 zero bits
    [TestCase(8, "5d9ed00a030e638bdb753a6a24fb900e5a63b8e73e6c25b6")]
    // Set 2, vector #16: message = 16 zero bits
    [TestCase(16, "aabbcca084acecd0511d1f6232a17bfaefa441b2982e5548")]
    // Set 2, vector #24: message = 24 zero bits
    [TestCase(24, "7f7a8ce9580077eb6fd53be8bb3e70650e2fdd8dbb44f5c7")]
    // Set 2, vector #32: message = 32 zero bits
    [TestCase(32, "605d1b8c132bf5d16f1a8bc2451733f7f0ff57fd5f49e298")]
    // Set 2, vector #40: message = 40 zero bits
    [TestCase(40, "7f3a0954a5c374566c72370d1d97c2ac8fa9b1e3cb216e31")]
    // Set 2, vector #48: message = 48 zero bits
    [TestCase(48, "b333735afdab30b4b597ccd137ac1ad2b30d4a047bad0127")]
    // Set 2, vector #56: message = 56 zero bits
    [TestCase(56, "1f27bb5926f35cf5d52a24817bf56cd17d79bb65abe85785")]
    // Set 2, vector #64: message = 64 zero bits
    [TestCase(64, "5229dc51a494b913f8e04c4c729c93cb8b260ca4ee8ea9d7")]
    // Set 2, vector #72: message = 72 zero bits
    [TestCase(72, "5dfe02959a64534e0e679937b712f7dde2c7b982597d315d")]
    // Set 2, vector #80: message = 80 zero bits
    [TestCase(80, "654d00c774fbe74cfe4c0a6dea5917823a6b20070cd0cccb")]
    // Set 2, vector #88: message = 88 zero bits
    [TestCase(88, "c82a6419844fc7028b52cac8186d63b85121aaacba622a87")]
    // Set 2, vector #96: message = 96 zero bits
    [TestCase(96, "06f6d65ef081afe892ac0946f275dbab9d3b6d9c55e517c9")]
    // Set 2, vector #104: message = 104 zero bits
    [TestCase(104, "42c40537a876d69df84ff36fba3127901b112b9e96688012")]
    // Set 2, vector #112: message = 112 zero bits
    [TestCase(112, "6fa00eb82505ebc4707f675b0a72a9f9795f647b550f155d")]
    // Set 2, vector #120: message = 120 zero bits
    [TestCase(120, "239549439cce539f304cb7a95160a033529b228ca406eff9")]
    // Set 2, vector #128: message = 128 zero bits
    [TestCase(128, "464b87921ccdaedbc0d6941610d1eb19e536036096403f32")]
    // Set 2, vector #136: message = 136 zero bits
    [TestCase(136, "f29cf9b53da4f9955e7bb766edbad59ea914e5354ddf9acf")]
    // Set 2, vector #144: message = 144 zero bits
    [TestCase(144, "e9b6baa124ba93a4501db9a92f212a14c538cf82c17e89b4")]
    // Set 2, vector #152: message = 152 zero bits
    [TestCase(152, "03eb6d4703efcf2e088515d3b902a1cf78711b7e7ce3af74")]
    // Set 2, vector #160: message = 160 zero bits
    [TestCase(160, "53bfcb1eb5ca9b2e8a4225e6c00584023ff8aa0017ad3a0d")]
    // Set 2, vector #168: message = 168 zero bits
    [TestCase(168, "67f6d2b74b13251432469b9ce6a7c91ead6e72b9cb51cef8")]
    // Set 2, vector #176: message = 176 zero bits
    [TestCase(176, "81a68b237ddc60c9c31b34b52a754a8a7b1f51d40781b988")]
    // Set 2, vector #184: message = 184 zero bits
    [TestCase(184, "e99e18449aeb4421cec31d1521c23445bc2598ea5da14a09")]
    // Set 2, vector #192: message = 192 zero bits
    [TestCase(192, "cdddcacfea7b70b485655ba3dc3f60dee4f6b8f861069e33")]
    // Set 2, vector #200: message = 200 zero bits
    [TestCase(200, "424cdde2e5478a29a71352aae538eafe9f1b6f07ae05137b")]
    // Set 2, vector #208: message = 208 zero bits
    [TestCase(208, "996b4dd292782a19d742b534916870023f32e72f1c197625")]
    // Set 2, vector #216: message = 216 zero bits
    [TestCase(216, "2c4b719e5e0bfbba616fb8ab35470d84b676c7d3a6395262")]
    // Set 2, vector #224: message = 224 zero bits
    [TestCase(224, "f178e06fc3319ba18f2eac3dcc5240d06bac062bcd5ca1ce")]
    // Set 2, vector #232: message = 232 zero bits
    [TestCase(232, "e899374c34aed37fbc9e0e4a0d37a13045639d5caf24095a")]
    // Set 2, vector #240: message = 240 zero bits
    [TestCase(240, "3d8e74f26682750feede30a305c9ca162c6bdd9b790bcc5d")]
    // Set 2, vector #248: message = 248 zero bits
    [TestCase(248, "3efcd915bb46020b8999c9ad56356fb91f93c4907c4012d5")]
    // Set 2, vector #256: message = 256 zero bits
    [TestCase(256, "739414bd4cd6ab967cd46a1d943412757d858b24d1c4ecf7")]
    // Set 2, vector #264: message = 264 zero bits
    [TestCase(264, "3615fe2bb3b94a00245a1b3df68b9d43bbad82b16bfcd6a5")]
    // Set 2, vector #272: message = 272 zero bits
    [TestCase(272, "9e9ad6783d3775885e65d05eda4262e179836acbb9867ce2")]
    // Set 2, vector #280: message = 280 zero bits
    [TestCase(280, "5d91c8314556534ff3dee0515334f09e16935538e347c029")]
    // Set 2, vector #288: message = 288 zero bits
    [TestCase(288, "e48325d26cbea5c14af5d2bc043242de2a5dc17ef5798ba0")]
    // Set 2, vector #296: message = 296 zero bits
    [TestCase(296, "0de25b928cf3e4fe85f46c18334d9c9dae995e4889068c4e")]
    // Set 2, vector #304: message = 304 zero bits
    [TestCase(304, "1bd4360038c1282e66538b156e9f604aa0262d4608184a5c")]
    // Set 2, vector #312: message = 312 zero bits
    [TestCase(312, "fcc72686ad012ff48d1471cd0ead606ec21a5e496db66103")]
    // Set 2, vector #320: message = 320 zero bits
    [TestCase(320, "f11d39950658dbdf786703e3edaaa3a654b4428ad419df11")]
    // Set 2, vector #328: message = 328 zero bits
    [TestCase(328, "2aface18da68984d907d1c0f647e9244d6976f4f471064b9")]
    // Set 2, vector #336: message = 336 zero bits
    [TestCase(336, "e2056969720c08b5c9c8f903416668a7f5b2d6f95046c5ff")]
    // Set 2, vector #344: message = 344 zero bits
    [TestCase(344, "d95bc879a68d549a5296bd34344c5acc4d826e54ecec346c")]
    // Set 2, vector #352: message = 352 zero bits
    [TestCase(352, "d33a7246729743643bf4b438fbb9bc2374f9e346a0868dc6")]
    // Set 2, vector #360: message = 360 zero bits
    [TestCase(360, "1201a8247225f31b928390b35787c046653249d0441f0aad")]
    // Set 2, vector #368: message = 368 zero bits
    [TestCase(368, "1e63b6124ef57a92b36c8ff837c38cc9072048ed98ee853f")]
    // Set 2, vector #376: message = 376 zero bits
    [TestCase(376, "f2e4b6637fdff18f785894eecea514e7b96b2409e62df3fb")]
    // Set 2, vector #384: message = 384 zero bits
    [TestCase(384, "10dd94b66ba6ae0498c9c7754844662e5d8b62e27d2c4d26")]
    // Set 2, vector #392: message = 392 zero bits
    [TestCase(392, "8bd37e3cf05e59537389672df921392a45cb57acfe9247a1")]
    // Set 2, vector #400: message = 400 zero bits
    [TestCase(400, "41621df28b038c0032508592f986c7c4832927cd1134b2b4")]
    // Set 2, vector #408: message = 408 zero bits
    [TestCase(408, "978365edbc762c10187f212bf9115d79fcbd489ec135ac9a")]
    // Set 2, vector #416: message = 416 zero bits
    [TestCase(416, "8c4a9c341016b2d74e1dc75478a20a57ec934c38e6d60df3")]
    // Set 2, vector #424: message = 424 zero bits
    [TestCase(424, "fd5a1dded7d38b987b582fd91e95ff8ed84ddf5d486a00eb")]
    // Set 2, vector #432: message = 432 zero bits
    [TestCase(432, "f5845cbba386319361d4042658606947fb96d72934378aa3")]
    // Set 2, vector #440: message = 440 zero bits
    [TestCase(440, "a4ee394b2a208e9b0a74c6d57568e470f6e658c44689fc63")]
    // Set 2, vector #448: message = 448 zero bits
    [TestCase(448, "19208aef976eea1a1296ab46bb8519e4e35cc3d26d2b574f")]
    // Set 2, vector #456: message = 456 zero bits
    [TestCase(456, "a0d74c6090806ae1b4a9a676950b940dc37d28f762af66dc")]
    // Set 2, vector #464: message = 464 zero bits
    [TestCase(464, "da1dca0f6e414b6634ecf34de132f3320be35ac8d6ab0bbb")]
    // Set 2, vector #472: message = 472 zero bits
    [TestCase(472, "49d948e0a5149a7b41f73c30b62feedbaba7dd9ffa9db383")]
    // Set 2, vector #480: message = 480 zero bits
    [TestCase(480, "95475fe7f5016a6fbb175ebf3b13efe41fcfe9249586bb2a")]
    // Set 2, vector #488: message = 488 zero bits
    [TestCase(488, "8aeef6feb5bf02f8acc6430fec5cc7858eedf9c1dbbe8f09")]
    // Set 2, vector #496: message = 496 zero bits
    [TestCase(496, "0e425380b928052574d82a3f604162f3021361517560271f")]
    // Set 2, vector #504: message = 504 zero bits
    [TestCase(504, "a857dd168b22b65a6dd2ea8035c4edc4b890453d14ba6052")]
    // Set 2, vector #512: message = 512 zero bits
    [TestCase(512, "33ff9966ddd692427a9bc4d611f3c74cf629a0544a1a7ed7")]
    // Set 2, vector #520: message = 520 zero bits
    [TestCase(520, "759d79778fa748f8e828a568c45b7e2774a6052e0a4a06a7")]
    // Set 2, vector #528: message = 528 zero bits
    [TestCase(528, "93e4986ec1bae0334662495e3261769214dfab96c6567a12")]
    // Set 2, vector #536: message = 536 zero bits
    [TestCase(536, "d50d44d48a7519b21c7acf59dcd56066c7c328f680f2fb7c")]
    // Set 2, vector #544: message = 544 zero bits
    [TestCase(544, "6c240cdcc41a5db56f7a88e25a04a2f3d10d33b6908d0f4c")]
    // Set 2, vector #552: message = 552 zero bits
    [TestCase(552, "d8581cf122c23e06a9a8781e6635113f76cbf21ecc520be7")]
    // Set 2, vector #560: message = 560 zero bits
    [TestCase(560, "1e763325671bee3e17fd894d7a4e1405315004563bfaa368")]
    // Set 2, vector #568: message = 568 zero bits
    [TestCase(568, "57b581cbf0ef91e38f4a306ffb3791a0be6e1fa96bde0703")]
    // Set 2, vector #576: message = 576 zero bits
    [TestCase(576, "0870537f7fd0a5f600e2b02b31878c2244f2e76c8d0ab421")]
    // Set 2, vector #584: message = 584 zero bits
    [TestCase(584, "6f1d28aa4eef347cae41fabbc528ae71345bac83d6572baf")]
    // Set 2, vector #592: message = 592 zero bits
    [TestCase(592, "704ce7d9895218daabaf9bdf944f7901571d0c24873984bf")]
    // Set 2, vector #600: message = 600 zero bits
    [TestCase(600, "1574d6ad7cabc7dfaee1520289e0ed8b26dc6195c5f588bd")]
    // Set 2, vector #608: message = 608 zero bits
    [TestCase(608, "257196f102e891e04acd046cf099a2191ace7f878b1c5ce2")]
    // Set 2, vector #616: message = 616 zero bits
    [TestCase(616, "359f480a3475f89093f33289c3edd28867c0e0f11af79939")]
    // Set 2, vector #624: message = 624 zero bits
    [TestCase(624, "8ca6ef62dd4e1445c729e3faff0b57df5ada90d714b906f6")]
    // Set 2, vector #632: message = 632 zero bits
    [TestCase(632, "d917b8c5cf18fbd88482f6754efc9d308ebcab912a609d5e")]
    // Set 2, vector #640: message = 640 zero bits
    [TestCase(640, "b3950a9d299a5a732cc0841f1efae62f3db20a707b98f3f5")]
    // Set 2, vector #648: message = 648 zero bits
    [TestCase(648, "4112b496a4ba7c67f040a48a30c3f48496fdd3ad2a4a9e6b")]
    // Set 2, vector #656: message = 656 zero bits
    [TestCase(656, "d663c288232d8512986f0c2f37f20a764afabf068f44ce62")]
    // Set 2, vector #664: message = 664 zero bits
    [TestCase(664, "4b0292082184e5727b98abcfd57197ee14ab5893e2cdd370")]
    // Set 2, vector #672: message = 672 zero bits
    [TestCase(672, "9eaf05d45a302f909e6850e28af8a88e51799e20ef75d0e3")]
    // Set 2, vector #680: message = 680 zero bits
    [TestCase(680, "ab8fbe9c09e9906200201f3afcef79aff29267ba19c63a82")]
    // Set 2, vector #688: message = 688 zero bits
    [TestCase(688, "db76df9a0d2e9d21b57ec44c99653f59348981467ec2476d")]
    // Set 2, vector #696: message = 696 zero bits
    [TestCase(696, "0c2ccbaeb70c5c1f85fafa01b1719f363d902716810f582e")]
    // Set 2, vector #704: message = 704 zero bits
    [TestCase(704, "fced365e31c7e4f3b06cb6720875a33e1ac45d047d071342")]
    // Set 2, vector #712: message = 712 zero bits
    [TestCase(712, "2fedfd926783a5c91d51bcc3228f2846243b95e5d858af07")]
    // Set 2, vector #720: message = 720 zero bits
    [TestCase(720, "c1789746c0e04e42f2ceaa374fbcedcfcb17afb816d3d9b5")]
    // Set 2, vector #728: message = 728 zero bits
    [TestCase(728, "c055a3a9ef84bd96aebae31c08b74ba22bd2489c70d25672")]
    // Set 2, vector #736: message = 736 zero bits
    [TestCase(736, "ae1aeeca1373d4348e4edc2b7f393a8f44a351aa952ad7f7")]
    // Set 2, vector #744: message = 744 zero bits
    [TestCase(744, "60ca04458514989969b5d3a1537f226cb54e3fce9cc9b134")]
    // Set 2, vector #752: message = 752 zero bits
    [TestCase(752, "20e29a4a4c36d7c2bade368564765ee0353709ce47d0e36a")]
    // Set 2, vector #760: message = 760 zero bits
    [TestCase(760, "8ce7840450b26de74b798056d30584dcc436ad79b061729d")]
    // Set 2, vector #768: message = 768 zero bits
    [TestCase(768, "05d2a28308c44536c591df21b02ab542af982b81a4c5e129")]
    // Set 2, vector #776: message = 776 zero bits
    [TestCase(776, "196acd3484e2f5fd51ac0cc667596ab0e764936c37a345b7")]
    // Set 2, vector #784: message = 784 zero bits
    [TestCase(784, "c4f29a86a5415a0086fec47cb3d46a71e8d224880657789a")]
    // Set 2, vector #792: message = 792 zero bits
    [TestCase(792, "c5ad956c7d06ec8651665176733fb2ef0d01be7e81e0f775")]
    // Set 2, vector #800: message = 800 zero bits
    [TestCase(800, "a5a54e12a9538a158e78ae09896dcb2ce31f14150625e615")]
    // Set 2, vector #808: message = 808 zero bits
    [TestCase(808, "239045220ef064d13637d503a6079ef21b5f2d02cf98fa5a")]
    // Set 2, vector #816: message = 816 zero bits
    [TestCase(816, "aaea04d2b11931d58016a9b68b3ff543c7bfd87823ea6aba")]
    // Set 2, vector #824: message = 824 zero bits
    [TestCase(824, "37838610bb3944fb3dfbb14b95a4007705b3773148e58ac3")]
    // Set 2, vector #832: message = 832 zero bits
    [TestCase(832, "3de1ecb5fec022c7cf8b4cf4affee41d85648eaef6b0f5a7")]
    // Set 2, vector #840: message = 840 zero bits
    [TestCase(840, "40224b9c7ecbbb69d1a5e0a3a0f249315ae1e7de859fd763")]
    // Set 2, vector #848: message = 848 zero bits
    [TestCase(848, "7ef8f229b824ea82f8e8834e799a67a0b946086bd9aa582b")]
    // Set 2, vector #856: message = 856 zero bits
    [TestCase(856, "2543eca4058c02efe62e2131e9a7627d6dcaa6c51a13a517")]
    // Set 2, vector #864: message = 864 zero bits
    [TestCase(864, "51e2b3a3d56d88bdb4f77ceac0d146b08c269eb50d7914d4")]
    // Set 2, vector #872: message = 872 zero bits
    [TestCase(872, "9a3a264f48d2bc4b08671b0d6ee58b4e0e87d19cfc561738")]
    // Set 2, vector #880: message = 880 zero bits
    [TestCase(880, "f8f8f7095f7ff1111811fb2b63f431b529ca740efa9a3350")]
    // Set 2, vector #888: message = 888 zero bits
    [TestCase(888, "e0bf4f81fb633ebf0092e6ad4ec8b6834a85df4f639f94d0")]
    // Set 2, vector #896: message = 896 zero bits
    [TestCase(896, "114bd7f8fca026ba9874dd79174ea1fb7275b8c7f2042871")]
    // Set 2, vector #904: message = 904 zero bits
    [TestCase(904, "bde5124eba58cd1929dd63e9a4a987296d93e78378ba7e21")]
    // Set 2, vector #912: message = 912 zero bits
    [TestCase(912, "faa1fa47dedc888043bc35bd97288c3e3e8702e3790a5ed4")]
    // Set 2, vector #920: message = 920 zero bits
    [TestCase(920, "4d0016cd63ccb3c917a9cac0a656abf1bf1f79a42d9fb4e5")]
    // Set 2, vector #928: message = 928 zero bits
    [TestCase(928, "1d9c9aa4bd15f3b6ddde9771259aa550f17ce01383dfc3e7")]
    // Set 2, vector #936: message = 936 zero bits
    [TestCase(936, "d70bcaa1810d6213a77935d751f52c8743c809c37dcb02ce")]
    // Set 2, vector #944: message = 944 zero bits
    [TestCase(944, "9759ae86b5cc71db9406a2abdd0537940d717e2953e4573f")]
    // Set 2, vector #952: message = 952 zero bits
    [TestCase(952, "a6452ef736d5cff79bc3c3dbaa7fc7b4b992ae7dbd87650b")]
    // Set 2, vector #960: message = 960 zero bits
    [TestCase(960, "fb7177ffe0e718c91348a8302c57129596149f042fcc99a6")]
    // Set 2, vector #968: message = 968 zero bits
    [TestCase(968, "a6fabd413d9faf90ac0a8d97f82b1d28761d9b3a7a3a2e2c")]
    // Set 2, vector #976: message = 976 zero bits
    [TestCase(976, "93e56ae559ec7bf41251b6c84700465bf78e0757576679b3")]
    // Set 2, vector #984: message = 984 zero bits
    [TestCase(984, "24f342f67741bfd5cca5e9c5c0d902cb6f93df12203e891a")]
    // Set 2, vector #992: message = 992 zero bits
    [TestCase(992, "be7803ae8a8c84b7567352c2e3a78be424784406d33f6930")]
    // Set 2, vector #1000: message = 1000 zero bits
    [TestCase(1000, "43a59ecab48d3784cd83b0887e92d208a0e7cec6da3a7146")]
    // Set 2, vector #1008: message = 1008 zero bits
    [TestCase(1008, "7d16dc5e00379ca0f13fa261ad5fdb56449adf9dad3810e1")]
    // Set 2, vector #1016: message = 1016 zero bits
    [TestCase(1016, "00a569ccadb17662483ca36230bcc6956ba5c1d5595c044a")]
    [Test]
    public void Set2_NZeroBits(int zeroBits, string expected)
    {
        byte[] input = new byte[zeroBits / 8];

        Assert.That(
            new Tiger().ComputeHash(input).ToHexString(),
            Is.EqualTo(expected));
    }

    // Set 3, vector #0: message = 512-bit string with a single 1-bit at bit position 0 (0*00,80,63*00)
    [TestCase(0, "b99f2beff1e64861ecb3d91b04c9ba4be6fc0fe7ce9653f3")]
    // Set 3, vector #1: message = 512-bit string with a single 1-bit at bit position 1 (0*00,40,63*00)
    [TestCase(1, "fbdd470ee15111676b477532d293019eb182ce9ef17c0b59")]
    // Set 3, vector #2: message = 512-bit string with a single 1-bit at bit position 2 (0*00,20,63*00)
    [TestCase(2, "d68bc840b64746a212810784cab2bbdfcc49fdc743aff5d4")]
    // Set 3, vector #3: message = 512-bit string with a single 1-bit at bit position 3 (0*00,10,63*00)
    [TestCase(3, "d6b280f151c286e2b8a78b3c80f181e192beec0a339f0453")]
    // Set 3, vector #4: message = 512-bit string with a single 1-bit at bit position 4 (0*00,08,63*00)
    [TestCase(4, "02fdbd79a641fdb807dd80699019bc97da69d692104fbfcb")]
    // Set 3, vector #5: message = 512-bit string with a single 1-bit at bit position 5 (0*00,04,63*00)
    [TestCase(5, "e30f39fbb7bb8c191e2cd9a970ec806ea64825e4cce782d7")]
    // Set 3, vector #6: message = 512-bit string with a single 1-bit at bit position 6 (0*00,02,63*00)
    [TestCase(6, "0521bc64d5c188320cb9ae9d2a89be291352f77c3e44772b")]
    // Set 3, vector #7: message = 512-bit string with a single 1-bit at bit position 7 (0*00,01,63*00)
    [TestCase(7, "60224f0b05145d00fb3c09e78522fe17fb7c64ac90af4be0")]
    // Set 3, vector #8: message = 512-bit string with a single 1-bit at bit position 8 (1*00,80,62*00)
    [TestCase(8, "3104be53e8a19ed90bb03da1fc5fbd052ee7d80b4ab31af2")]
    // Set 3, vector #9: message = 512-bit string with a single 1-bit at bit position 9 (1*00,40,62*00)
    [TestCase(9, "ece34e9d1bba44ebaaf18254812da74e1b250d874049471f")]
    // Set 3, vector #10: message = 512-bit string with a single 1-bit at bit position 10 (1*00,20,62*00)
    [TestCase(10, "7fbef692d8f3db59912960e1c4f255d65cfa93e64cda00b3")]
    // Set 3, vector #11: message = 512-bit string with a single 1-bit at bit position 11 (1*00,10,62*00)
    [TestCase(11, "180c2b906440036cb48ed7dbd670cdd06054734ca9e3e531")]
    // Set 3, vector #12: message = 512-bit string with a single 1-bit at bit position 12 (1*00,08,62*00)
    [TestCase(12, "ec1c85f1c4361ccc979fa94565ce47ba766b26c03e0155ed")]
    // Set 3, vector #13: message = 512-bit string with a single 1-bit at bit position 13 (1*00,04,62*00)
    [TestCase(13, "0cb103fe2f16046bcf473c0ef5f30510094b327a811303ac")]
    // Set 3, vector #14: message = 512-bit string with a single 1-bit at bit position 14 (1*00,02,62*00)
    [TestCase(14, "35e499f9fcce1b0cfe442fe493333763c8e5f956a255ddbe")]
    // Set 3, vector #15: message = 512-bit string with a single 1-bit at bit position 15 (1*00,01,62*00)
    [TestCase(15, "e8cfb0b7651dcf73891553fe1ad3dc0f1bf5ca89e2243771")]
    // Set 3, vector #16: message = 512-bit string with a single 1-bit at bit position 16 (2*00,80,61*00)
    [TestCase(16, "9f375efc406edb4dc7008c6adf57ce7bc6072bd39593651a")]
    // Set 3, vector #17: message = 512-bit string with a single 1-bit at bit position 17 (2*00,40,61*00)
    [TestCase(17, "c40960ee520a3f6e38938c4d774695fab9aa99ed98724686")]
    // Set 3, vector #18: message = 512-bit string with a single 1-bit at bit position 18 (2*00,20,61*00)
    [TestCase(18, "c925142a228b90dc4eee8d740480095b72eef71717af230d")]
    // Set 3, vector #19: message = 512-bit string with a single 1-bit at bit position 19 (2*00,10,61*00)
    [TestCase(19, "49f67d2ee9e5e07754eb3fb587a5dfc9a5a5f1af952abb90")]
    // Set 3, vector #20: message = 512-bit string with a single 1-bit at bit position 20 (2*00,08,61*00)
    [TestCase(20, "8ea4a53fb597b8612b751b25b4d67a3211bd9b55810830fb")]
    // Set 3, vector #21: message = 512-bit string with a single 1-bit at bit position 21 (2*00,04,61*00)
    [TestCase(21, "7f8a9779678c20d7b26126ce54cf40d586d639038e0d898a")]
    // Set 3, vector #22: message = 512-bit string with a single 1-bit at bit position 22 (2*00,02,61*00)
    [TestCase(22, "45b2d2247df2be8762f7c2bfb1d282db99686b8c61f12dc2")]
    // Set 3, vector #23: message = 512-bit string with a single 1-bit at bit position 23 (2*00,01,61*00)
    [TestCase(23, "5af3f43a65a123f25318b108322f1422fbdd4e2088b3fcc5")]
    // Set 3, vector #24: message = 512-bit string with a single 1-bit at bit position 24 (3*00,80,60*00)
    [TestCase(24, "255ba44e43bb186ac95a8ba873f27c17d4209a7cda0743e8")]
    // Set 3, vector #25: message = 512-bit string with a single 1-bit at bit position 25 (3*00,40,60*00)
    [TestCase(25, "6cc1c5fe50a6a3e1a8c9151e529627b7825e797ca2996763")]
    // Set 3, vector #26: message = 512-bit string with a single 1-bit at bit position 26 (3*00,20,60*00)
    [TestCase(26, "4c8e2574514f1908500775d706e66cb5e098a07763cb29a8")]
    // Set 3, vector #27: message = 512-bit string with a single 1-bit at bit position 27 (3*00,10,60*00)
    [TestCase(27, "80e15b5d7dd082786b73bfa7c11abe846cc08992d82082ef")]
    // Set 3, vector #28: message = 512-bit string with a single 1-bit at bit position 28 (3*00,08,60*00)
    [TestCase(28, "9aaedc20a2b5c9b3ac1feab011e0bc63c3f14a77716745b4")]
    // Set 3, vector #29: message = 512-bit string with a single 1-bit at bit position 29 (3*00,04,60*00)
    [TestCase(29, "20fddfc28496f4b7c474d1dc0d2556b71a0bbe0008fbca74")]
    // Set 3, vector #30: message = 512-bit string with a single 1-bit at bit position 30 (3*00,02,60*00)
    [TestCase(30, "6c5437a6a7acd3882300183fbe7b474cb7c0e45df4bf126e")]
    // Set 3, vector #31: message = 512-bit string with a single 1-bit at bit position 31 (3*00,01,60*00)
    [TestCase(31, "3220e4de2b99fd792057ca379ec8e0fb9277b2b0afcaf7e1")]
    // Set 3, vector #32: message = 512-bit string with a single 1-bit at bit position 32 (4*00,80,59*00)
    [TestCase(32, "5605262344aed0f46f6aa94aae288a936b3783d7b0c96ebb")]
    // Set 3, vector #33: message = 512-bit string with a single 1-bit at bit position 33 (4*00,40,59*00)
    [TestCase(33, "79fe05ed00ea9fbe5c5a411b7be9d0ab7e95fcac4944fb5a")]
    // Set 3, vector #34: message = 512-bit string with a single 1-bit at bit position 34 (4*00,20,59*00)
    [TestCase(34, "5632b77a86b06f60fb38f6f8d7b8acb076610cdb17c45f3b")]
    // Set 3, vector #35: message = 512-bit string with a single 1-bit at bit position 35 (4*00,10,59*00)
    [TestCase(35, "6f1c90b7ce7d352a1eaf908eaaeb69de70cfea924fa1f322")]
    // Set 3, vector #36: message = 512-bit string with a single 1-bit at bit position 36 (4*00,08,59*00)
    [TestCase(36, "b0582d1882ac0b5c534293abb751072eacfcbccd7760b739")]
    // Set 3, vector #37: message = 512-bit string with a single 1-bit at bit position 37 (4*00,04,59*00)
    [TestCase(37, "d56cc1f5522e00ef7f25da7c524cfbef639e04ed232fda74")]
    // Set 3, vector #38: message = 512-bit string with a single 1-bit at bit position 38 (4*00,02,59*00)
    [TestCase(38, "fdd3e72bd41951ff6ca729207f9ee320f277c240c5aba6ce")]
    // Set 3, vector #39: message = 512-bit string with a single 1-bit at bit position 39 (4*00,01,59*00)
    [TestCase(39, "25c341efbf8e0197dd7aa0d098be9c262ea24a5abf1956dc")]
    // Set 3, vector #40: message = 512-bit string with a single 1-bit at bit position 40 (5*00,80,58*00)
    [TestCase(40, "3d8e11219c1f4a655de818dd5bae94724292d1fc1f2c0451")]
    // Set 3, vector #41: message = 512-bit string with a single 1-bit at bit position 41 (5*00,40,58*00)
    [TestCase(41, "78d0c2aeaab13e6957111303bce092987f38b125654aeb06")]
    // Set 3, vector #42: message = 512-bit string with a single 1-bit at bit position 42 (5*00,20,58*00)
    [TestCase(42, "76ce1a38d5408fcf5c60f231f8624d22ebe4f3c2a77833ca")]
    // Set 3, vector #43: message = 512-bit string with a single 1-bit at bit position 43 (5*00,10,58*00)
    [TestCase(43, "a1478f92acd8afbf1383f566e8074249c576c6c01573c816")]
    // Set 3, vector #44: message = 512-bit string with a single 1-bit at bit position 44 (5*00,08,58*00)
    [TestCase(44, "eef978c6730a5a51e0c67ca0cd591718f48e586924dacac3")]
    // Set 3, vector #45: message = 512-bit string with a single 1-bit at bit position 45 (5*00,04,58*00)
    [TestCase(45, "d244e12581769df1260ad3b9badfeaacaec10f08d0bc20b8")]
    // Set 3, vector #46: message = 512-bit string with a single 1-bit at bit position 46 (5*00,02,58*00)
    [TestCase(46, "6c88a229ff9769c257ae208427684e2bd2f2616fb11dc61e")]
    // Set 3, vector #47: message = 512-bit string with a single 1-bit at bit position 47 (5*00,01,58*00)
    [TestCase(47, "f9aa7d877f5b192a751d6956225fbb166e70bb5373ea03b5")]
    // Set 3, vector #48: message = 512-bit string with a single 1-bit at bit position 48 (6*00,80,57*00)
    [TestCase(48, "8e5fc1110e41e417b771f4860bd7180a8771ec8be3f51371")]
    // Set 3, vector #49: message = 512-bit string with a single 1-bit at bit position 49 (6*00,40,57*00)
    [TestCase(49, "16a04075744a70693edc2823e6d3f53f8bd7da82f61c988a")]
    // Set 3, vector #50: message = 512-bit string with a single 1-bit at bit position 50 (6*00,20,57*00)
    [TestCase(50, "daa5dce2246aa0b16dfcb5a6de1148a4667cf130cb0fe57a")]
    // Set 3, vector #51: message = 512-bit string with a single 1-bit at bit position 51 (6*00,10,57*00)
    [TestCase(51, "7935c3eac77062032e4da41cfe266db7b1cead6a92f36531")]
    // Set 3, vector #52: message = 512-bit string with a single 1-bit at bit position 52 (6*00,08,57*00)
    [TestCase(52, "12fafe2dd9fe0f928585dbffdf2fc940329f4ca2c428ffa2")]
    // Set 3, vector #53: message = 512-bit string with a single 1-bit at bit position 53 (6*00,04,57*00)
    [TestCase(53, "b5af46b22173e04ec7c73d201d230e76aff7e25e7c64c9a1")]
    // Set 3, vector #54: message = 512-bit string with a single 1-bit at bit position 54 (6*00,02,57*00)
    [TestCase(54, "04a39346609cc870a34bfe4bc381391e5096eecc0420cbe0")]
    // Set 3, vector #55: message = 512-bit string with a single 1-bit at bit position 55 (6*00,01,57*00)
    [TestCase(55, "8e30346b3cf6a33a5df960349e79e318a559177a10132ae5")]
    // Set 3, vector #56: message = 512-bit string with a single 1-bit at bit position 56 (7*00,80,56*00)
    [TestCase(56, "e010fe9a2a139af552d7a22d5d04d59abe9f26099565b139")]
    // Set 3, vector #57: message = 512-bit string with a single 1-bit at bit position 57 (7*00,40,56*00)
    [TestCase(57, "7e3a17f0489c5d1cf249bdfd6d839d17797e5f91655061df")]
    // Set 3, vector #58: message = 512-bit string with a single 1-bit at bit position 58 (7*00,20,56*00)
    [TestCase(58, "db0edcb6f326ffc5ec6c23a9b23630110bcf3ef1623090c7")]
    // Set 3, vector #59: message = 512-bit string with a single 1-bit at bit position 59 (7*00,10,56*00)
    [TestCase(59, "0e878d8d2984f9a638dff1a309ea4b436d24fa40b3bc5f4d")]
    // Set 3, vector #60: message = 512-bit string with a single 1-bit at bit position 60 (7*00,08,56*00)
    [TestCase(60, "ae09f204a5e6eea22badd0042d00d48e60643343c951c79d")]
    // Set 3, vector #61: message = 512-bit string with a single 1-bit at bit position 61 (7*00,04,56*00)
    [TestCase(61, "5411134e8112ebd21a89ca726d6c3293baf1522031bfed57")]
    // Set 3, vector #62: message = 512-bit string with a single 1-bit at bit position 62 (7*00,02,56*00)
    [TestCase(62, "1cc1d5b8489f213f6a0519811867ca70aab68b93768b2eab")]
    // Set 3, vector #63: message = 512-bit string with a single 1-bit at bit position 63 (7*00,01,56*00)
    [TestCase(63, "a16d7299661cc6978ae949cf9f607e286913ca0615e12ceb")]
    // Set 3, vector #64: message = 512-bit string with a single 1-bit at bit position 64 (8*00,80,55*00)
    [TestCase(64, "9a2a8ee8963be88df83d5761d490ffb0450e9c450542cb08")]
    // Set 3, vector #65: message = 512-bit string with a single 1-bit at bit position 65 (8*00,40,55*00)
    [TestCase(65, "fac9c5fb38bf7ce0902dc3e447d3d4d6dd369dbe94a8ab67")]
    // Set 3, vector #66: message = 512-bit string with a single 1-bit at bit position 66 (8*00,20,55*00)
    [TestCase(66, "c430caa3fd05b674624bb549b3a565c9f1a93d8e4ae429e0")]
    // Set 3, vector #67: message = 512-bit string with a single 1-bit at bit position 67 (8*00,10,55*00)
    [TestCase(67, "d03c16013acb204439b0b84c5ec0507c07ead360114bb6d7")]
    // Set 3, vector #68: message = 512-bit string with a single 1-bit at bit position 68 (8*00,08,55*00)
    [TestCase(68, "44f6f5efa89f2302b9e4b6710efa1bd79f2589575f57b7a0")]
    // Set 3, vector #69: message = 512-bit string with a single 1-bit at bit position 69 (8*00,04,55*00)
    [TestCase(69, "c392af0e93d619a0faac3fc2ee960de9464df3f3b87728d6")]
    // Set 3, vector #70: message = 512-bit string with a single 1-bit at bit position 70 (8*00,02,55*00)
    [TestCase(70, "bf1c5cf1b59a39c9efd3d46f9144e7e7cc75f53c83be87ab")]
    // Set 3, vector #71: message = 512-bit string with a single 1-bit at bit position 71 (8*00,01,55*00)
    [TestCase(71, "f4deafa84b6859f0b32d04da3cf8ded931870eb8eba086b6")]
    // Set 3, vector #72: message = 512-bit string with a single 1-bit at bit position 72 (9*00,80,54*00)
    [TestCase(72, "68b3511e9a930cc1e465ddadd3813e79e5235690e279a53a")]
    // Set 3, vector #73: message = 512-bit string with a single 1-bit at bit position 73 (9*00,40,54*00)
    [TestCase(73, "d98b1c76bf4216804783dd2a082f5722ae7049717ac6bee4")]
    // Set 3, vector #74: message = 512-bit string with a single 1-bit at bit position 74 (9*00,20,54*00)
    [TestCase(74, "8fe146611b75e5e6527f0e2516f09090fabe1ae0f51d9965")]
    // Set 3, vector #75: message = 512-bit string with a single 1-bit at bit position 75 (9*00,10,54*00)
    [TestCase(75, "b6f4518c9b5a082ba4951eefee8991d2605395d04ffd9784")]
    // Set 3, vector #76: message = 512-bit string with a single 1-bit at bit position 76 (9*00,08,54*00)
    [TestCase(76, "0c4c268e0243354a31c576b053fceccd320d864892dd4452")]
    // Set 3, vector #77: message = 512-bit string with a single 1-bit at bit position 77 (9*00,04,54*00)
    [TestCase(77, "4fcbca86daad5ee31427339f45db698c56f4ef5977c62346")]
    // Set 3, vector #78: message = 512-bit string with a single 1-bit at bit position 78 (9*00,02,54*00)
    [TestCase(78, "d63400c91f46ceb1f73427a1dd61920e5d98250cd7b21d61")]
    // Set 3, vector #79: message = 512-bit string with a single 1-bit at bit position 79 (9*00,01,54*00)
    [TestCase(79, "2002be33aa6783f40109e747e27231c652fc90b304f91218")]
    // Set 3, vector #80: message = 512-bit string with a single 1-bit at bit position 80 (10*00,80,53*00)
    [TestCase(80, "a8fedbd8a393c41857ea09b457fdb42078049b3f269c1431")]
    // Set 3, vector #81: message = 512-bit string with a single 1-bit at bit position 81 (10*00,40,53*00)
    [TestCase(81, "d2c06b7d56774863ab6f3a9f8ffd79fb56ff130906b16596")]
    // Set 3, vector #82: message = 512-bit string with a single 1-bit at bit position 82 (10*00,20,53*00)
    [TestCase(82, "5d8339715d342e8ddcb7cf18f4878d2221bb05fc4b2563bd")]
    // Set 3, vector #83: message = 512-bit string with a single 1-bit at bit position 83 (10*00,10,53*00)
    [TestCase(83, "06def00e4151bbfa011d87096b16c09a955b1059eba03393")]
    // Set 3, vector #84: message = 512-bit string with a single 1-bit at bit position 84 (10*00,08,53*00)
    [TestCase(84, "36386be0645e7577bff63baac50532912ebb7026b120e472")]
    // Set 3, vector #85: message = 512-bit string with a single 1-bit at bit position 85 (10*00,04,53*00)
    [TestCase(85, "8e4cac8fe8c09463a5726b0fd3335a09e8971b498ccfc14e")]
    // Set 3, vector #86: message = 512-bit string with a single 1-bit at bit position 86 (10*00,02,53*00)
    [TestCase(86, "45ea2ae4ad4b1e0c6958fabc69939e1a19300e28946638e8")]
    // Set 3, vector #87: message = 512-bit string with a single 1-bit at bit position 87 (10*00,01,53*00)
    [TestCase(87, "7c97246a7834ecf7074dcad08a8b4bf3e8a68157889b97e4")]
    // Set 3, vector #88: message = 512-bit string with a single 1-bit at bit position 88 (11*00,80,52*00)
    [TestCase(88, "0f040c8cb0c777ee04086ddeac53751d037fc41a62df3d64")]
    // Set 3, vector #89: message = 512-bit string with a single 1-bit at bit position 89 (11*00,40,52*00)
    [TestCase(89, "011a9d0417a070da0d425e835f03c68d0bd8762a7174c0a6")]
    // Set 3, vector #90: message = 512-bit string with a single 1-bit at bit position 90 (11*00,20,52*00)
    [TestCase(90, "76b90e3049f98281369b0acd1d2193ef2f63a25f75d9fea1")]
    // Set 3, vector #91: message = 512-bit string with a single 1-bit at bit position 91 (11*00,10,52*00)
    [TestCase(91, "733dbc18bb0821cd1b33210bd9018f2eaf405e0a281328b4")]
    // Set 3, vector #92: message = 512-bit string with a single 1-bit at bit position 92 (11*00,08,52*00)
    [TestCase(92, "4c3b42fea3da2b23ae3c723b22522aecc84bb1d5cd2f9e51")]
    // Set 3, vector #93: message = 512-bit string with a single 1-bit at bit position 93 (11*00,04,52*00)
    [TestCase(93, "77396616e87fdeebdb6276b30422b04c2098f85f0085371d")]
    // Set 3, vector #94: message = 512-bit string with a single 1-bit at bit position 94 (11*00,02,52*00)
    [TestCase(94, "6bd882666b2089f5a3904f91e26b34263bef463456486eca")]
    // Set 3, vector #95: message = 512-bit string with a single 1-bit at bit position 95 (11*00,01,52*00)
    [TestCase(95, "1aa8bc49c40eeada030ee802c336d83d75c3eeecdf365ab2")]
    // Set 3, vector #96: message = 512-bit string with a single 1-bit at bit position 96 (12*00,80,51*00)
    [TestCase(96, "6e9615a0291aeb33d37fff3bddaf628178009820457f0737")]
    // Set 3, vector #97: message = 512-bit string with a single 1-bit at bit position 97 (12*00,40,51*00)
    [TestCase(97, "f78cb6642756e3253a46fc55e5c852b5d209cb886f1953d4")]
    // Set 3, vector #98: message = 512-bit string with a single 1-bit at bit position 98 (12*00,20,51*00)
    [TestCase(98, "3d900b55c9cd9e821512415b734b06a28b8efb0488f9eb4e")]
    // Set 3, vector #99: message = 512-bit string with a single 1-bit at bit position 99 (12*00,10,51*00)
    [TestCase(99, "1d534936be6e2831e83661e0568b170ef52712899e2f8a8c")]
    // Set 3, vector #100: message = 512-bit string with a single 1-bit at bit position 100 (12*00,08,51*00)
    [TestCase(100, "68d08dca280f71f6e33fe81f56bf5d98bb498b720f8294f4")]
    // Set 3, vector #101: message = 512-bit string with a single 1-bit at bit position 101 (12*00,04,51*00)
    [TestCase(101, "d4d1339c8797918aeb4000ce0b75eb741eea852b7e5fef35")]
    // Set 3, vector #102: message = 512-bit string with a single 1-bit at bit position 102 (12*00,02,51*00)
    [TestCase(102, "f6204099d4c1b7f82bf0a1364a6322c3578a46f354a68622")]
    // Set 3, vector #103: message = 512-bit string with a single 1-bit at bit position 103 (12*00,01,51*00)
    [TestCase(103, "fc94f4dfb37b4674843e0cd9dafde149d89667915defaefa")]
    // Set 3, vector #104: message = 512-bit string with a single 1-bit at bit position 104 (13*00,80,50*00)
    [TestCase(104, "f64c25ed176b388e022a3aa4622975f1cec7a9a359d1d28a")]
    // Set 3, vector #105: message = 512-bit string with a single 1-bit at bit position 105 (13*00,40,50*00)
    [TestCase(105, "ce3230d5a7b57e82f92d8a36485b0ef70b3a8430391907f8")]
    // Set 3, vector #106: message = 512-bit string with a single 1-bit at bit position 106 (13*00,20,50*00)
    [TestCase(106, "d9ac7b94226a60fc7d99cd796fd5b6ea36ae798047e1b53d")]
    // Set 3, vector #107: message = 512-bit string with a single 1-bit at bit position 107 (13*00,10,50*00)
    [TestCase(107, "8a9f12d8d9df81e43e9dc038fba927a3a0a0d6fa43749d2d")]
    // Set 3, vector #108: message = 512-bit string with a single 1-bit at bit position 108 (13*00,08,50*00)
    [TestCase(108, "ccae282196a07b02e896fddbc71616298bbbc436bed3d424")]
    // Set 3, vector #109: message = 512-bit string with a single 1-bit at bit position 109 (13*00,04,50*00)
    [TestCase(109, "09503a7a95b31206d16fc3a3a6730cb379f413c255b0916a")]
    // Set 3, vector #110: message = 512-bit string with a single 1-bit at bit position 110 (13*00,02,50*00)
    [TestCase(110, "0d799b12af89a92e0e91237f37236ba484b5192b468f92b4")]
    // Set 3, vector #111: message = 512-bit string with a single 1-bit at bit position 111 (13*00,01,50*00)
    [TestCase(111, "04a3597758a82ee3eaa34f5b0fb1198a1177b3b3b8dd583c")]
    // Set 3, vector #112: message = 512-bit string with a single 1-bit at bit position 112 (14*00,80,49*00)
    [TestCase(112, "bac0b8be5a41bb8186cabad7a32f17559db8579d2a32ed35")]
    // Set 3, vector #113: message = 512-bit string with a single 1-bit at bit position 113 (14*00,40,49*00)
    [TestCase(113, "96b5ad3931a54df4c0754ffd17e2ed27eedba480d7dec700")]
    // Set 3, vector #114: message = 512-bit string with a single 1-bit at bit position 114 (14*00,20,49*00)
    [TestCase(114, "4a3e600fe13f444b31e03cfa0863f9e316f83f68f16d509d")]
    // Set 3, vector #115: message = 512-bit string with a single 1-bit at bit position 115 (14*00,10,49*00)
    [TestCase(115, "b5da026ae3bfbfac6d2ab00a16ecfba40130e1817e26e6fd")]
    // Set 3, vector #116: message = 512-bit string with a single 1-bit at bit position 116 (14*00,08,49*00)
    [TestCase(116, "635799a28e0e31ef6da157be71327548e1ebbe93d39a40ce")]
    // Set 3, vector #117: message = 512-bit string with a single 1-bit at bit position 117 (14*00,04,49*00)
    [TestCase(117, "00a7c94ac7d6da73af3537816d7535f6501c81e9d0b70c30")]
    // Set 3, vector #118: message = 512-bit string with a single 1-bit at bit position 118 (14*00,02,49*00)
    [TestCase(118, "cea02ceb43d209aba6217234278931ecb509813a516c8770")]
    // Set 3, vector #119: message = 512-bit string with a single 1-bit at bit position 119 (14*00,01,49*00)
    [TestCase(119, "460f8608c1ce8a7ed701c8d46d800e5097dd421321a595bf")]
    // Set 3, vector #120: message = 512-bit string with a single 1-bit at bit position 120 (15*00,80,48*00)
    [TestCase(120, "595b7a837ea74ae2a9c2a4dd9915c684e4003a78c908eb34")]
    // Set 3, vector #121: message = 512-bit string with a single 1-bit at bit position 121 (15*00,40,48*00)
    [TestCase(121, "40a34377b74d9c7404e69898da030f47c7b4f5125379799c")]
    // Set 3, vector #122: message = 512-bit string with a single 1-bit at bit position 122 (15*00,20,48*00)
    [TestCase(122, "011a1626acde5490d40d6d3b212e4296dbcfaa310c0d0a7d")]
    // Set 3, vector #123: message = 512-bit string with a single 1-bit at bit position 123 (15*00,10,48*00)
    [TestCase(123, "0c38a676e739b11bf2b5f305dfc38c1194b67d5bd9abdd3b")]
    // Set 3, vector #124: message = 512-bit string with a single 1-bit at bit position 124 (15*00,08,48*00)
    [TestCase(124, "b2bdb49cbb6a27d90dc43caef626531e3794b02a4b557363")]
    // Set 3, vector #125: message = 512-bit string with a single 1-bit at bit position 125 (15*00,04,48*00)
    [TestCase(125, "925f73f9bf011425b3c855eb93ff2b3702994957c90a6e71")]
    // Set 3, vector #126: message = 512-bit string with a single 1-bit at bit position 126 (15*00,02,48*00)
    [TestCase(126, "c5438e4f6f20fa52579ea70dbe976e8ed0cd0ca79f0ff667")]
    // Set 3, vector #127: message = 512-bit string with a single 1-bit at bit position 127 (15*00,01,48*00)
    [TestCase(127, "9c19ce6e144c81edbefa42762cce7687d82d90c80e6e4dd7")]
    // Set 3, vector #128: message = 512-bit string with a single 1-bit at bit position 128 (16*00,80,47*00)
    [TestCase(128, "f6f514983734179b56a2db5810d2fef9fbaae792df757ee6")]
    // Set 3, vector #129: message = 512-bit string with a single 1-bit at bit position 129 (16*00,40,47*00)
    [TestCase(129, "47ea4d78437e145e56490dd5c47788bec899ab249a782af1")]
    // Set 3, vector #130: message = 512-bit string with a single 1-bit at bit position 130 (16*00,20,47*00)
    [TestCase(130, "751fcb36a8b567673e9571b4f359cb7452913de68458233b")]
    // Set 3, vector #131: message = 512-bit string with a single 1-bit at bit position 131 (16*00,10,47*00)
    [TestCase(131, "6b86faa0426879f9c1a6f4a9f26ff19dadcd0ba2c34273f2")]
    // Set 3, vector #132: message = 512-bit string with a single 1-bit at bit position 132 (16*00,08,47*00)
    [TestCase(132, "8abd32bed2814c6428812b67cb7228bf02ac80ec80c5771c")]
    // Set 3, vector #133: message = 512-bit string with a single 1-bit at bit position 133 (16*00,04,47*00)
    [TestCase(133, "026ee4b31888e474e20f1627b30475ffee90bafa2e214ce2")]
    // Set 3, vector #134: message = 512-bit string with a single 1-bit at bit position 134 (16*00,02,47*00)
    [TestCase(134, "6ea00649517124d6598c2cbb109b8f8ac445771a9550263d")]
    // Set 3, vector #135: message = 512-bit string with a single 1-bit at bit position 135 (16*00,01,47*00)
    [TestCase(135, "9029bd1306510d7bfcef39b7e3e6f3a62993a810141919a4")]
    // Set 3, vector #136: message = 512-bit string with a single 1-bit at bit position 136 (17*00,80,46*00)
    [TestCase(136, "802be35c1d0356aa8d7e7830c1426aa9789cf9b1b75c7145")]
    // Set 3, vector #137: message = 512-bit string with a single 1-bit at bit position 137 (17*00,40,46*00)
    [TestCase(137, "78d1fe031819e727172b1fb5a0ec87ac33c494c1e37c222e")]
    // Set 3, vector #138: message = 512-bit string with a single 1-bit at bit position 138 (17*00,20,46*00)
    [TestCase(138, "e87a76683f7b6d8ca2b47c8c41f346764053d8841fbe610e")]
    // Set 3, vector #139: message = 512-bit string with a single 1-bit at bit position 139 (17*00,10,46*00)
    [TestCase(139, "e3e18819d97cd24e6c82af5212876375134d9401e1cfb25b")]
    // Set 3, vector #140: message = 512-bit string with a single 1-bit at bit position 140 (17*00,08,46*00)
    [TestCase(140, "528d81d4d77b3c9360d1ccb3d8d906fad4baeeb8c417af8e")]
    // Set 3, vector #141: message = 512-bit string with a single 1-bit at bit position 141 (17*00,04,46*00)
    [TestCase(141, "940509dde91065297f51c95d6d61196bcaddffbfe43a0490")]
    // Set 3, vector #142: message = 512-bit string with a single 1-bit at bit position 142 (17*00,02,46*00)
    [TestCase(142, "1f745ad4161ee006a4260d7249e0b68b0453b01819eb2a14")]
    // Set 3, vector #143: message = 512-bit string with a single 1-bit at bit position 143 (17*00,01,46*00)
    [TestCase(143, "b1aa443faa0b47e51a307ecac7faf07ca8732e715513c738")]
    // Set 3, vector #144: message = 512-bit string with a single 1-bit at bit position 144 (18*00,80,45*00)
    [TestCase(144, "cb30a43a2de29002ece22bd0ca7fa5c40e0f1ee3c9784249")]
    // Set 3, vector #145: message = 512-bit string with a single 1-bit at bit position 145 (18*00,40,45*00)
    [TestCase(145, "a5b6d8400303e5118489ce082241808027945c143d1200ac")]
    // Set 3, vector #146: message = 512-bit string with a single 1-bit at bit position 146 (18*00,20,45*00)
    [TestCase(146, "ffb82281b7b2cdff2e83440cfec036d03c26bd5133aa56c8")]
    // Set 3, vector #147: message = 512-bit string with a single 1-bit at bit position 147 (18*00,10,45*00)
    [TestCase(147, "08f21816d77a3d5f7dfffc5477c4eb78af660d7c32b1b6f0")]
    // Set 3, vector #148: message = 512-bit string with a single 1-bit at bit position 148 (18*00,08,45*00)
    [TestCase(148, "286fc4ea0ba3ee25ca28cd635da1077ba00b7bbe1d319c9c")]
    // Set 3, vector #149: message = 512-bit string with a single 1-bit at bit position 149 (18*00,04,45*00)
    [TestCase(149, "abd221dece666c1e0ade89ed127001b1ae8b37a3249bc237")]
    // Set 3, vector #150: message = 512-bit string with a single 1-bit at bit position 150 (18*00,02,45*00)
    [TestCase(150, "efd037ead7168c5b48e18dbb0bfe94e7a7337ed9f9dc0b60")]
    // Set 3, vector #151: message = 512-bit string with a single 1-bit at bit position 151 (18*00,01,45*00)
    [TestCase(151, "17a915bb90d878000a07bbf2f7c29605541ccbb2ba33ba9b")]
    // Set 3, vector #152: message = 512-bit string with a single 1-bit at bit position 152 (19*00,80,44*00)
    [TestCase(152, "edba011909174dacc7276fb748da3d72037688e09b471cdb")]
    // Set 3, vector #153: message = 512-bit string with a single 1-bit at bit position 153 (19*00,40,44*00)
    [TestCase(153, "18646ab2dfac64e3d1b8298f9da48f8acd3ec8e9b6c091d2")]
    // Set 3, vector #154: message = 512-bit string with a single 1-bit at bit position 154 (19*00,20,44*00)
    [TestCase(154, "5bb55c940c48c5f173356ed2f76f135bb33c49c6ff401ce8")]
    // Set 3, vector #155: message = 512-bit string with a single 1-bit at bit position 155 (19*00,10,44*00)
    [TestCase(155, "444ccfdecbbcaac55fd538c84fece4ad05e1f86ca2183046")]
    // Set 3, vector #156: message = 512-bit string with a single 1-bit at bit position 156 (19*00,08,44*00)
    [TestCase(156, "0dd2986ebe58b62051c5f8558b33b2150e2162273a21d2d6")]
    // Set 3, vector #157: message = 512-bit string with a single 1-bit at bit position 157 (19*00,04,44*00)
    [TestCase(157, "bbd0be785d950fee7272a6a42e20eef9fcc96da0862a9d4f")]
    // Set 3, vector #158: message = 512-bit string with a single 1-bit at bit position 158 (19*00,02,44*00)
    [TestCase(158, "c6ee3736bed22f09a3082957d5d2d9939e926de56b23e540")]
    // Set 3, vector #159: message = 512-bit string with a single 1-bit at bit position 159 (19*00,01,44*00)
    [TestCase(159, "f272aa5cc30126ca15acf94904ea44a28068bd3b3ed74bdb")]
    // Set 3, vector #160: message = 512-bit string with a single 1-bit at bit position 160 (20*00,80,43*00)
    [TestCase(160, "24713f450026d6d9717475558f33a84cec5b8ec74367a1f4")]
    // Set 3, vector #161: message = 512-bit string with a single 1-bit at bit position 161 (20*00,40,43*00)
    [TestCase(161, "021a9ecfc35a18bc91568f76a06ea7b6f068b1b45e725f2c")]
    // Set 3, vector #162: message = 512-bit string with a single 1-bit at bit position 162 (20*00,20,43*00)
    [TestCase(162, "54027e9b61191c3ade350615d809ec6a4bf7fe926946f93b")]
    // Set 3, vector #163: message = 512-bit string with a single 1-bit at bit position 163 (20*00,10,43*00)
    [TestCase(163, "27c362b26734609e760ed30e492273a2ec0786cece1b62f7")]
    // Set 3, vector #164: message = 512-bit string with a single 1-bit at bit position 164 (20*00,08,43*00)
    [TestCase(164, "c56a7c83a9f780dbfc564564d60b110894b3462bf202b31b")]
    // Set 3, vector #165: message = 512-bit string with a single 1-bit at bit position 165 (20*00,04,43*00)
    [TestCase(165, "e46dae97bf1d1433b91e7c4b30a3d11189bd1959f363c8aa")]
    // Set 3, vector #166: message = 512-bit string with a single 1-bit at bit position 166 (20*00,02,43*00)
    [TestCase(166, "dfffd3ee84ce33edbd6ccbdf9fdbc4c6cd9f6c3663ab3124")]
    // Set 3, vector #167: message = 512-bit string with a single 1-bit at bit position 167 (20*00,01,43*00)
    [TestCase(167, "ca9d313c0a9d62198c2528b856627bc9c70dd1c6523aa09d")]
    // Set 3, vector #168: message = 512-bit string with a single 1-bit at bit position 168 (21*00,80,42*00)
    [TestCase(168, "dab676cba9abc9799e4416e703cd4c89348f3513d93bce58")]
    // Set 3, vector #169: message = 512-bit string with a single 1-bit at bit position 169 (21*00,40,42*00)
    [TestCase(169, "383c379ee484cb248af0008f339f2b76c25db122abe46c2b")]
    // Set 3, vector #170: message = 512-bit string with a single 1-bit at bit position 170 (21*00,20,42*00)
    [TestCase(170, "466c5466009bff5b4d9639cc2ddffbec31663189a11a3f06")]
    // Set 3, vector #171: message = 512-bit string with a single 1-bit at bit position 171 (21*00,10,42*00)
    [TestCase(171, "5c2457fb54624d291d0223fdca7ce3eafb85b6d492408a9d")]
    // Set 3, vector #172: message = 512-bit string with a single 1-bit at bit position 172 (21*00,08,42*00)
    [TestCase(172, "fe593dc31045c782ec6b52216fc64b35fd33ee3904ba9966")]
    // Set 3, vector #173: message = 512-bit string with a single 1-bit at bit position 173 (21*00,04,42*00)
    [TestCase(173, "d7174534437e6168c2ef60b0ea9dc61add8098c0694539ef")]
    // Set 3, vector #174: message = 512-bit string with a single 1-bit at bit position 174 (21*00,02,42*00)
    [TestCase(174, "75fdfffaf4f1d44dd610ceddb215e16593340ede583c875a")]
    // Set 3, vector #175: message = 512-bit string with a single 1-bit at bit position 175 (21*00,01,42*00)
    [TestCase(175, "36eaa91b577fb20178b0f06fbf369d07fbce8445bb36774d")]
    // Set 3, vector #176: message = 512-bit string with a single 1-bit at bit position 176 (22*00,80,41*00)
    [TestCase(176, "9068e188528160bc3b2c2036b4b6140bfcbc98a031847132")]
    // Set 3, vector #177: message = 512-bit string with a single 1-bit at bit position 177 (22*00,40,41*00)
    [TestCase(177, "42e86596db6ea0724ce131cc379f5a3f37646c87026dfb87")]
    // Set 3, vector #178: message = 512-bit string with a single 1-bit at bit position 178 (22*00,20,41*00)
    [TestCase(178, "733642dd7d4f08a2303b7517974ac6d9e6ec65fbed56cb05")]
    // Set 3, vector #179: message = 512-bit string with a single 1-bit at bit position 179 (22*00,10,41*00)
    [TestCase(179, "92abce48f750c364c5fc649e3e2168e5be83f6176a2dc552")]
    // Set 3, vector #180: message = 512-bit string with a single 1-bit at bit position 180 (22*00,08,41*00)
    [TestCase(180, "bb841126ebd38f36a63fda47fd5971dff6d9cf0432811535")]
    // Set 3, vector #181: message = 512-bit string with a single 1-bit at bit position 181 (22*00,04,41*00)
    [TestCase(181, "1a5f8b7f34376121b1ba35fb19dd2de6a1ffe55d22703940")]
    // Set 3, vector #182: message = 512-bit string with a single 1-bit at bit position 182 (22*00,02,41*00)
    [TestCase(182, "a4705aa774708f6d6aeabd6b527c973dd3b955e144812bc5")]
    // Set 3, vector #183: message = 512-bit string with a single 1-bit at bit position 183 (22*00,01,41*00)
    [TestCase(183, "ada04c7993477041403a144c15bbfee889a6f835b9f968df")]
    // Set 3, vector #184: message = 512-bit string with a single 1-bit at bit position 184 (23*00,80,40*00)
    [TestCase(184, "2f4179071804ec9280cd2ea6e265ad77633f5196cf8edb32")]
    // Set 3, vector #185: message = 512-bit string with a single 1-bit at bit position 185 (23*00,40,40*00)
    [TestCase(185, "4378bd6082b465adb4007cbdc5f764c402adcbee4347c08f")]
    // Set 3, vector #186: message = 512-bit string with a single 1-bit at bit position 186 (23*00,20,40*00)
    [TestCase(186, "f75b2a3267b96ca1ee4191b99ce78b079333f10ef184d91a")]
    // Set 3, vector #187: message = 512-bit string with a single 1-bit at bit position 187 (23*00,10,40*00)
    [TestCase(187, "c3891913d02202a3dfd2bfe70edb992275744136452c566f")]
    // Set 3, vector #188: message = 512-bit string with a single 1-bit at bit position 188 (23*00,08,40*00)
    [TestCase(188, "07b465a5110b6f1d8cc50b4716a5b5ce9985cd0a7a857eae")]
    // Set 3, vector #189: message = 512-bit string with a single 1-bit at bit position 189 (23*00,04,40*00)
    [TestCase(189, "aa3e818edb7190f12ad58d9a4a9dab53209aee83f5b3c554")]
    // Set 3, vector #190: message = 512-bit string with a single 1-bit at bit position 190 (23*00,02,40*00)
    [TestCase(190, "c570cad73e05b2f8283a26726f07baa339ee78ed7ca42f62")]
    // Set 3, vector #191: message = 512-bit string with a single 1-bit at bit position 191 (23*00,01,40*00)
    [TestCase(191, "b48ec775851c9ae303f05ac8e51e62ff169c175792c2627a")]
    // Set 3, vector #192: message = 512-bit string with a single 1-bit at bit position 192 (24*00,80,39*00)
    [TestCase(192, "1e3047a18ccba9f21d1e58f90fc2f8100d94227e29df84a0")]
    // Set 3, vector #193: message = 512-bit string with a single 1-bit at bit position 193 (24*00,40,39*00)
    [TestCase(193, "5ca88d9c7d388bcf7877fe0f8cdd5ec767dec73783b60195")]
    // Set 3, vector #194: message = 512-bit string with a single 1-bit at bit position 194 (24*00,20,39*00)
    [TestCase(194, "f0aff7784660e13949eebc8a817db227d7dc2248eb0f659b")]
    // Set 3, vector #195: message = 512-bit string with a single 1-bit at bit position 195 (24*00,10,39*00)
    [TestCase(195, "9b5d9ab548ce2cb1b4f121b5bcacb724a02a655e56650014")]
    // Set 3, vector #196: message = 512-bit string with a single 1-bit at bit position 196 (24*00,08,39*00)
    [TestCase(196, "da5d70ac87db9ab9a19d7e79fa3820b9a6855f148a662e9e")]
    // Set 3, vector #197: message = 512-bit string with a single 1-bit at bit position 197 (24*00,04,39*00)
    [TestCase(197, "0da0aa0a4187c2ac05b220ab88498fc244fcef7fcc59692a")]
    // Set 3, vector #198: message = 512-bit string with a single 1-bit at bit position 198 (24*00,02,39*00)
    [TestCase(198, "defc6e4e0ff252a652cad76c06429d7d902f80d0c132ec2c")]
    // Set 3, vector #199: message = 512-bit string with a single 1-bit at bit position 199 (24*00,01,39*00)
    [TestCase(199, "fb8ea1191f9272038017d3d10b0f901514490b119c3c086f")]
    // Set 3, vector #200: message = 512-bit string with a single 1-bit at bit position 200 (25*00,80,38*00)
    [TestCase(200, "a0f433c8ef9f86ec52989cc77b999ea02827ea0d57f00766")]
    // Set 3, vector #201: message = 512-bit string with a single 1-bit at bit position 201 (25*00,40,38*00)
    [TestCase(201, "73c51e27f033bdcf09e29c19740ac05676c7da219c83f019")]
    // Set 3, vector #202: message = 512-bit string with a single 1-bit at bit position 202 (25*00,20,38*00)
    [TestCase(202, "c1a41e1999a6e7ed8d2407005608a44999c0918f009f12bb")]
    // Set 3, vector #203: message = 512-bit string with a single 1-bit at bit position 203 (25*00,10,38*00)
    [TestCase(203, "c1de2fb59a6a6cc45d3e1a9a502f0327e4e0582692882e01")]
    // Set 3, vector #204: message = 512-bit string with a single 1-bit at bit position 204 (25*00,08,38*00)
    [TestCase(204, "fa371922f657875b03268090c91ef8a7d968486efcbe853d")]
    // Set 3, vector #205: message = 512-bit string with a single 1-bit at bit position 205 (25*00,04,38*00)
    [TestCase(205, "d7786ffe8f9411e982d591c63a364483a733a005d8dd4f52")]
    // Set 3, vector #206: message = 512-bit string with a single 1-bit at bit position 206 (25*00,02,38*00)
    [TestCase(206, "ea71a84a2ae43700e2d6cbf9705809f38eb01e3aa3500981")]
    // Set 3, vector #207: message = 512-bit string with a single 1-bit at bit position 207 (25*00,01,38*00)
    [TestCase(207, "aee84693bea5105467dfff30e694772f31148cceca362d0b")]
    // Set 3, vector #208: message = 512-bit string with a single 1-bit at bit position 208 (26*00,80,37*00)
    [TestCase(208, "02c9565a480dfe315479d62bffff915768411199596d0067")]
    // Set 3, vector #209: message = 512-bit string with a single 1-bit at bit position 209 (26*00,40,37*00)
    [TestCase(209, "0ea5da49521f8c298eb3a65b157d3b0e42e0bda0eed10eb3")]
    // Set 3, vector #210: message = 512-bit string with a single 1-bit at bit position 210 (26*00,20,37*00)
    [TestCase(210, "a8f8e5533e0025ddf4421ea099d9c553736b86626649bfac")]
    // Set 3, vector #211: message = 512-bit string with a single 1-bit at bit position 211 (26*00,10,37*00)
    [TestCase(211, "76d357bcb224f3b59dd6286a3ea0d4c2d09699e68ed7d4e3")]
    // Set 3, vector #212: message = 512-bit string with a single 1-bit at bit position 212 (26*00,08,37*00)
    [TestCase(212, "202794850a8b2a8d611473c84f18835f322d32e04214502f")]
    // Set 3, vector #213: message = 512-bit string with a single 1-bit at bit position 213 (26*00,04,37*00)
    [TestCase(213, "1bed2b5daa818e27eaca9ea5bc6b5d88ff7605cbc529c423")]
    // Set 3, vector #214: message = 512-bit string with a single 1-bit at bit position 214 (26*00,02,37*00)
    [TestCase(214, "6fcef79bbb8b556d597071e6e86815575c36955db95ff0c9")]
    // Set 3, vector #215: message = 512-bit string with a single 1-bit at bit position 215 (26*00,01,37*00)
    [TestCase(215, "5c76af9054b56a78ee4bae2f69e54eb4a4dcca9251ec323f")]
    // Set 3, vector #216: message = 512-bit string with a single 1-bit at bit position 216 (27*00,80,36*00)
    [TestCase(216, "8645904a860b9227cc2ebe31269bcb033d12626d4e7b1e07")]
    // Set 3, vector #217: message = 512-bit string with a single 1-bit at bit position 217 (27*00,40,36*00)
    [TestCase(217, "5ccaa2d96a4b90dd33ca1a8f63d9a32785fce91fe9d261fe")]
    // Set 3, vector #218: message = 512-bit string with a single 1-bit at bit position 218 (27*00,20,36*00)
    [TestCase(218, "644aef13ca34442715af3b71f6f40863b9fe5b68d9aea69d")]
    // Set 3, vector #219: message = 512-bit string with a single 1-bit at bit position 219 (27*00,10,36*00)
    [TestCase(219, "bb8f2fceca6dbe2233d94cc9617c0c924251503e15ecbefd")]
    // Set 3, vector #220: message = 512-bit string with a single 1-bit at bit position 220 (27*00,08,36*00)
    [TestCase(220, "c0ce5b9858dcac7c2a7fd41ead46c1d1f4a55c612eb87095")]
    // Set 3, vector #221: message = 512-bit string with a single 1-bit at bit position 221 (27*00,04,36*00)
    [TestCase(221, "c3209b535b1893d292f24aa705a54ac6893f5c34dfc0b89b")]
    // Set 3, vector #222: message = 512-bit string with a single 1-bit at bit position 222 (27*00,02,36*00)
    [TestCase(222, "4a9362d913330be01f8aa9a40621cf2bae0aee998182bfd8")]
    // Set 3, vector #223: message = 512-bit string with a single 1-bit at bit position 223 (27*00,01,36*00)
    [TestCase(223, "6757b6725238fdf3aa6e92ce05242dc7a138f55a8a2b8cdf")]
    // Set 3, vector #224: message = 512-bit string with a single 1-bit at bit position 224 (28*00,80,35*00)
    [TestCase(224, "9c1efcc39e943db17478f55c2e8f5aabe665a257a74e7cc7")]
    // Set 3, vector #225: message = 512-bit string with a single 1-bit at bit position 225 (28*00,40,35*00)
    [TestCase(225, "9e48ea08af2bc00367d950d2a0be14d0f26b71fbf3997b10")]
    // Set 3, vector #226: message = 512-bit string with a single 1-bit at bit position 226 (28*00,20,35*00)
    [TestCase(226, "a6bbd6177af40dddccf8cc8b8218833b8a89d6be122e12aa")]
    // Set 3, vector #227: message = 512-bit string with a single 1-bit at bit position 227 (28*00,10,35*00)
    [TestCase(227, "f7bae51827f6c16f31508a28d362de9ba4984e47c88dc037")]
    // Set 3, vector #228: message = 512-bit string with a single 1-bit at bit position 228 (28*00,08,35*00)
    [TestCase(228, "65dd7ff5bb8ce8d5f84480bf5a0e35127cd736a1cde7bc12")]
    // Set 3, vector #229: message = 512-bit string with a single 1-bit at bit position 229 (28*00,04,35*00)
    [TestCase(229, "e8531e2c7329ed60b7246e6246b1fee13b1b70f1a119ce54")]
    // Set 3, vector #230: message = 512-bit string with a single 1-bit at bit position 230 (28*00,02,35*00)
    [TestCase(230, "7b26f57ef6d56f8966afb3af6c9bce1c1948396ce4ffb1f2")]
    // Set 3, vector #231: message = 512-bit string with a single 1-bit at bit position 231 (28*00,01,35*00)
    [TestCase(231, "d6efc3ad5e62e9055c414d01e11e0ec9374b5f4486af92d9")]
    // Set 3, vector #232: message = 512-bit string with a single 1-bit at bit position 232 (29*00,80,34*00)
    [TestCase(232, "b4000a22b7ece2b3bc2695a2e98a9f4fc981de2f44a80ca3")]
    // Set 3, vector #233: message = 512-bit string with a single 1-bit at bit position 233 (29*00,40,34*00)
    [TestCase(233, "30f506642345e45d1116318d8f9849a640b13c27291f5b83")]
    // Set 3, vector #234: message = 512-bit string with a single 1-bit at bit position 234 (29*00,20,34*00)
    [TestCase(234, "e02c8dbaaa96f301081e0f6f6ff3163d11b0340c5154e06d")]
    // Set 3, vector #235: message = 512-bit string with a single 1-bit at bit position 235 (29*00,10,34*00)
    [TestCase(235, "4d176a285408ca3e69faa2f90b980cd10bed31f3b7c31f15")]
    // Set 3, vector #236: message = 512-bit string with a single 1-bit at bit position 236 (29*00,08,34*00)
    [TestCase(236, "8bbecf1aad25fdc805039e0b0ae53c72b2d598400fad8a0f")]
    // Set 3, vector #237: message = 512-bit string with a single 1-bit at bit position 237 (29*00,04,34*00)
    [TestCase(237, "68213c2cb2c200ae8e130125f0da1a81af46dea7a32564b0")]
    // Set 3, vector #238: message = 512-bit string with a single 1-bit at bit position 238 (29*00,02,34*00)
    [TestCase(238, "b65cae529f4f5640ec8e61d7b18dcabf5c42d09d16638e02")]
    // Set 3, vector #239: message = 512-bit string with a single 1-bit at bit position 239 (29*00,01,34*00)
    [TestCase(239, "6d9bdf35483f61b8b41df2bb3dab479ce960916a91768ba9")]
    // Set 3, vector #240: message = 512-bit string with a single 1-bit at bit position 240 (30*00,80,33*00)
    [TestCase(240, "c7065fcfbd627402b557d08ee245e4b792079cba32e7e956")]
    // Set 3, vector #241: message = 512-bit string with a single 1-bit at bit position 241 (30*00,40,33*00)
    [TestCase(241, "fa7cac5fc22f2af0ff1e052d28817a65966b2b0c1c2f8792")]
    // Set 3, vector #242: message = 512-bit string with a single 1-bit at bit position 242 (30*00,20,33*00)
    [TestCase(242, "204a233e044b2c07ebbd2c529a8d578a07b21bb674ee4d64")]
    // Set 3, vector #243: message = 512-bit string with a single 1-bit at bit position 243 (30*00,10,33*00)
    [TestCase(243, "5d64c8d0554606505d54bdf395d6608ae15d23144284c05f")]
    // Set 3, vector #244: message = 512-bit string with a single 1-bit at bit position 244 (30*00,08,33*00)
    [TestCase(244, "c90a9b1d92220ca0f3f4a8e65155fe0e1d152c89213e96d9")]
    // Set 3, vector #245: message = 512-bit string with a single 1-bit at bit position 245 (30*00,04,33*00)
    [TestCase(245, "3c8673a6ed62c5ffc880d24a000053ed7042329424181dff")]
    // Set 3, vector #246: message = 512-bit string with a single 1-bit at bit position 246 (30*00,02,33*00)
    [TestCase(246, "732d68c9aaef89d27676a87aea0f975bc31e9b7184aabe49")]
    // Set 3, vector #247: message = 512-bit string with a single 1-bit at bit position 247 (30*00,01,33*00)
    [TestCase(247, "61d3540ef01107cbedca147f615b0da929474344fa8dab0d")]
    // Set 3, vector #248: message = 512-bit string with a single 1-bit at bit position 248 (31*00,80,32*00)
    [TestCase(248, "fbf56e336ff510ada9a801f84e4792fd8e9b1c3b44b4d666")]
    // Set 3, vector #249: message = 512-bit string with a single 1-bit at bit position 249 (31*00,40,32*00)
    [TestCase(249, "fd5eb3f4bf2e475ca451c856b2f576fce1cac3b700348176")]
    // Set 3, vector #250: message = 512-bit string with a single 1-bit at bit position 250 (31*00,20,32*00)
    [TestCase(250, "e5d6f6af3bb3d2d22975ab500da24b5783e651c1afadbcc1")]
    // Set 3, vector #251: message = 512-bit string with a single 1-bit at bit position 251 (31*00,10,32*00)
    [TestCase(251, "22c7efd25977630807c1d0fd7dc220ff426d589bebf3f818")]
    // Set 3, vector #252: message = 512-bit string with a single 1-bit at bit position 252 (31*00,08,32*00)
    [TestCase(252, "38c0b8ed87706f4a7c2dc5eadcd01c72193261cf37c196ef")]
    // Set 3, vector #253: message = 512-bit string with a single 1-bit at bit position 253 (31*00,04,32*00)
    [TestCase(253, "caa17eb9893a85ebe650736a0b56fdcc9ddf6916707d1b99")]
    // Set 3, vector #254: message = 512-bit string with a single 1-bit at bit position 254 (31*00,02,32*00)
    [TestCase(254, "1fc43409c387a59f2702d1120ca69ae1eb8bcc072aebcc89")]
    // Set 3, vector #255: message = 512-bit string with a single 1-bit at bit position 255 (31*00,01,32*00)
    [TestCase(255, "9d5cad387705f97f784279c85b5c09d3a8216c3151bb8bb5")]
    // Set 3, vector #256: message = 512-bit string with a single 1-bit at bit position 256 (32*00,80,31*00)
    [TestCase(256, "dc1ebb94f3e0e6703daa5715a7e826554db9ede756b2eed2")]
    // Set 3, vector #257: message = 512-bit string with a single 1-bit at bit position 257 (32*00,40,31*00)
    [TestCase(257, "5e626e0fbb4cae926ac717ec009caee23b5cd3062359e20a")]
    // Set 3, vector #258: message = 512-bit string with a single 1-bit at bit position 258 (32*00,20,31*00)
    [TestCase(258, "f348bf048db8d98d0bd0666b520ab255b12ca6047b3166af")]
    // Set 3, vector #259: message = 512-bit string with a single 1-bit at bit position 259 (32*00,10,31*00)
    [TestCase(259, "8f929c79dde5de2794998170efcabce511637a29810abf47")]
    // Set 3, vector #260: message = 512-bit string with a single 1-bit at bit position 260 (32*00,08,31*00)
    [TestCase(260, "fe4661ee9dd9fd928d2af9b5898eaeab617e88369457dd67")]
    // Set 3, vector #261: message = 512-bit string with a single 1-bit at bit position 261 (32*00,04,31*00)
    [TestCase(261, "6e0c9bce677ea50439e02731b301300511643ac1fe00125d")]
    // Set 3, vector #262: message = 512-bit string with a single 1-bit at bit position 262 (32*00,02,31*00)
    [TestCase(262, "4589434d3be9d44ef45df1ed91aa97d812ed55dd869b9067")]
    // Set 3, vector #263: message = 512-bit string with a single 1-bit at bit position 263 (32*00,01,31*00)
    [TestCase(263, "0c0dc9daad3351b7ce17f8d1f6dbda62f91fcf6c93019c45")]
    // Set 3, vector #264: message = 512-bit string with a single 1-bit at bit position 264 (33*00,80,30*00)
    [TestCase(264, "07fd597941c0a30a137256d65e5d2430eba2c6ef24979e00")]
    // Set 3, vector #265: message = 512-bit string with a single 1-bit at bit position 265 (33*00,40,30*00)
    [TestCase(265, "eefc74ecc53c334768d59eeb02b49a462a976cad32fa9f4c")]
    // Set 3, vector #266: message = 512-bit string with a single 1-bit at bit position 266 (33*00,20,30*00)
    [TestCase(266, "292ee351e25622ef85a07c0c161fc0fbc09229c176998d35")]
    // Set 3, vector #267: message = 512-bit string with a single 1-bit at bit position 267 (33*00,10,30*00)
    [TestCase(267, "7ed81d7b5ad71e60f04e388d2e29e044ee253d701d213ed1")]
    // Set 3, vector #268: message = 512-bit string with a single 1-bit at bit position 268 (33*00,08,30*00)
    [TestCase(268, "56a2f7e6f85975bfce0705a124ae4cbf7c3015690304521d")]
    // Set 3, vector #269: message = 512-bit string with a single 1-bit at bit position 269 (33*00,04,30*00)
    [TestCase(269, "b07ea50183596a2430f3dec13f96845d1070a3d32f5ec066")]
    // Set 3, vector #270: message = 512-bit string with a single 1-bit at bit position 270 (33*00,02,30*00)
    [TestCase(270, "526f6bbf1ebe525ecf7efbe693a06b746307726f2011529c")]
    // Set 3, vector #271: message = 512-bit string with a single 1-bit at bit position 271 (33*00,01,30*00)
    [TestCase(271, "89ebe9219a9ac412bec88ba321030b4aaa257b6410f7719b")]
    // Set 3, vector #272: message = 512-bit string with a single 1-bit at bit position 272 (34*00,80,29*00)
    [TestCase(272, "abd5fe2e6da870d5b894b35e72e41d590a01e40303524335")]
    // Set 3, vector #273: message = 512-bit string with a single 1-bit at bit position 273 (34*00,40,29*00)
    [TestCase(273, "1e3d537d9580a74f2d7fc71ee241923ab3848d11a1a5644c")]
    // Set 3, vector #274: message = 512-bit string with a single 1-bit at bit position 274 (34*00,20,29*00)
    [TestCase(274, "f580664ab99a6b50bfa21019261d91b3a1238fb129b0797a")]
    // Set 3, vector #275: message = 512-bit string with a single 1-bit at bit position 275 (34*00,10,29*00)
    [TestCase(275, "2db79d2513802f939d4608e4ffe38d1cd5ffe7b667ce3eec")]
    // Set 3, vector #276: message = 512-bit string with a single 1-bit at bit position 276 (34*00,08,29*00)
    [TestCase(276, "13b1f534dacac2836c67b4b410151ae550aff9c977b6a3d5")]
    // Set 3, vector #277: message = 512-bit string with a single 1-bit at bit position 277 (34*00,04,29*00)
    [TestCase(277, "86abfe6988dfe9d6c9a884942946be74115987ea3c6af477")]
    // Set 3, vector #278: message = 512-bit string with a single 1-bit at bit position 278 (34*00,02,29*00)
    [TestCase(278, "9fb58a6c6822d1f7bf3ac52bd210132fd6dd1e823d3ce95c")]
    // Set 3, vector #279: message = 512-bit string with a single 1-bit at bit position 279 (34*00,01,29*00)
    [TestCase(279, "1f5e0c29ebe8a28b934e7932c0d120f2f01cfa87dc089e0c")]
    // Set 3, vector #280: message = 512-bit string with a single 1-bit at bit position 280 (35*00,80,28*00)
    [TestCase(280, "bea84869592df1fd12127f891ca9dafee767226868f878db")]
    // Set 3, vector #281: message = 512-bit string with a single 1-bit at bit position 281 (35*00,40,28*00)
    [TestCase(281, "6fc0df95d191f492399afc32c4f536f43c14e189da93396c")]
    // Set 3, vector #282: message = 512-bit string with a single 1-bit at bit position 282 (35*00,20,28*00)
    [TestCase(282, "33e9415ea0edb2bac1dd210b9cc2f5d7f46b5b07c5efcc3f")]
    // Set 3, vector #283: message = 512-bit string with a single 1-bit at bit position 283 (35*00,10,28*00)
    [TestCase(283, "cd933be80058afbbc9ffd6590ca2f53b3696e7f86cbde8cd")]
    // Set 3, vector #284: message = 512-bit string with a single 1-bit at bit position 284 (35*00,08,28*00)
    [TestCase(284, "15f89b44ff00a4cb930233fadb49a824f0ab540636a0e8a5")]
    // Set 3, vector #285: message = 512-bit string with a single 1-bit at bit position 285 (35*00,04,28*00)
    [TestCase(285, "33c345bffa20c8f0b92ac6f3f063e477f1cda525c35e68ab")]
    // Set 3, vector #286: message = 512-bit string with a single 1-bit at bit position 286 (35*00,02,28*00)
    [TestCase(286, "617ee74c600a5b9d5c591984222dc000642fa97ecaf6948f")]
    // Set 3, vector #287: message = 512-bit string with a single 1-bit at bit position 287 (35*00,01,28*00)
    [TestCase(287, "e50ff576a78a5ff73038f307740ffb190f405aaf65909c7b")]
    // Set 3, vector #288: message = 512-bit string with a single 1-bit at bit position 288 (36*00,80,27*00)
    [TestCase(288, "10f16b3b9be9762f603dc156a2626d0a92c49d6788433292")]
    // Set 3, vector #289: message = 512-bit string with a single 1-bit at bit position 289 (36*00,40,27*00)
    [TestCase(289, "65c75607c3085ee0df99ac88fcb71feea3e95d1995027b90")]
    // Set 3, vector #290: message = 512-bit string with a single 1-bit at bit position 290 (36*00,20,27*00)
    [TestCase(290, "a95a236ceaa6fe6a33dbd6b2ff2cc61dcd06b576d34d8bf9")]
    // Set 3, vector #291: message = 512-bit string with a single 1-bit at bit position 291 (36*00,10,27*00)
    [TestCase(291, "94701d90637f543b83ac736d448d915ab56acf688aa2a9bf")]
    // Set 3, vector #292: message = 512-bit string with a single 1-bit at bit position 292 (36*00,08,27*00)
    [TestCase(292, "c005d8c2069cb7f291c7214165383ecc418999fadf197ed3")]
    // Set 3, vector #293: message = 512-bit string with a single 1-bit at bit position 293 (36*00,04,27*00)
    [TestCase(293, "f02715ba20879fe16ca382f3f33b35da09273f524a832ce0")]
    // Set 3, vector #294: message = 512-bit string with a single 1-bit at bit position 294 (36*00,02,27*00)
    [TestCase(294, "925f4c6b45f07d01f1033ae426e554fe30ad5664f89eb521")]
    // Set 3, vector #295: message = 512-bit string with a single 1-bit at bit position 295 (36*00,01,27*00)
    [TestCase(295, "da89e876647b2b17b726dabf0620b5791b8d910cb9e7323d")]
    // Set 3, vector #296: message = 512-bit string with a single 1-bit at bit position 296 (37*00,80,26*00)
    [TestCase(296, "a3817aec34558ce5c4554b4bb652d52e0fb834d66173b40a")]
    // Set 3, vector #297: message = 512-bit string with a single 1-bit at bit position 297 (37*00,40,26*00)
    [TestCase(297, "ec4599db388f66c10af7c24987aaab6d02cf431602c321d3")]
    // Set 3, vector #298: message = 512-bit string with a single 1-bit at bit position 298 (37*00,20,26*00)
    [TestCase(298, "d7bbccc448440cd6bff93d8ca1dc309be47e51c823b85ebb")]
    // Set 3, vector #299: message = 512-bit string with a single 1-bit at bit position 299 (37*00,10,26*00)
    [TestCase(299, "2cab4f11be0bb64b4f16f707df30f465a279c6972fbcd7d9")]
    // Set 3, vector #300: message = 512-bit string with a single 1-bit at bit position 300 (37*00,08,26*00)
    [TestCase(300, "12e4d1ef75cbca5369eb440776f117eda8b536a35c26f139")]
    // Set 3, vector #301: message = 512-bit string with a single 1-bit at bit position 301 (37*00,04,26*00)
    [TestCase(301, "17444b27596cbc519fbc8f2b90d68d05bcf51608acc3d304")]
    // Set 3, vector #302: message = 512-bit string with a single 1-bit at bit position 302 (37*00,02,26*00)
    [TestCase(302, "d76a8b2e986eb16cd6121ced58295f0cf5eb02deb60f98cc")]
    // Set 3, vector #303: message = 512-bit string with a single 1-bit at bit position 303 (37*00,01,26*00)
    [TestCase(303, "164e3829b70e59570d2a5b24a0f1c67a974dfff1ef5bf2ea")]
    // Set 3, vector #304: message = 512-bit string with a single 1-bit at bit position 304 (38*00,80,25*00)
    [TestCase(304, "0ee8b5dd7e5a285ebe11965b574517b949c3487937453b2b")]
    // Set 3, vector #305: message = 512-bit string with a single 1-bit at bit position 305 (38*00,40,25*00)
    [TestCase(305, "e3639d864d20ecb48d8c2b8f892d97a7fecf83937c48c2dc")]
    // Set 3, vector #306: message = 512-bit string with a single 1-bit at bit position 306 (38*00,20,25*00)
    [TestCase(306, "4434c996b25fe43ca24746396e50c157139c57787675ce17")]
    // Set 3, vector #307: message = 512-bit string with a single 1-bit at bit position 307 (38*00,10,25*00)
    [TestCase(307, "6d1693269bba7630b6c083ea6d8aa16f0512f07c214251a9")]
    // Set 3, vector #308: message = 512-bit string with a single 1-bit at bit position 308 (38*00,08,25*00)
    [TestCase(308, "a1d5c7abddf9fa51fb5c9ae0008fa953ea83063c93e49319")]
    // Set 3, vector #309: message = 512-bit string with a single 1-bit at bit position 309 (38*00,04,25*00)
    [TestCase(309, "9bac4a7fff14b34f32f10eb2b6a3a61a13c255db176d6fcb")]
    // Set 3, vector #310: message = 512-bit string with a single 1-bit at bit position 310 (38*00,02,25*00)
    [TestCase(310, "c6bd779ee2f9ff6a4accda2e33fd0c62d641733e414d5b36")]
    // Set 3, vector #311: message = 512-bit string with a single 1-bit at bit position 311 (38*00,01,25*00)
    [TestCase(311, "f0d656506de265ec28f1781dacb76d1c7575dc55c15a40dc")]
    // Set 3, vector #312: message = 512-bit string with a single 1-bit at bit position 312 (39*00,80,24*00)
    [TestCase(312, "0e95fd14633037441cd9afe78391ffe73aafefe532b8f7d6")]
    // Set 3, vector #313: message = 512-bit string with a single 1-bit at bit position 313 (39*00,40,24*00)
    [TestCase(313, "afa01b52d549ff4c8b6dc71bba6cfa27e8ea03046b95f6ef")]
    // Set 3, vector #314: message = 512-bit string with a single 1-bit at bit position 314 (39*00,20,24*00)
    [TestCase(314, "9e63417d3df651a3353fb6573ffaed9df4abd7f68aaaa051")]
    // Set 3, vector #315: message = 512-bit string with a single 1-bit at bit position 315 (39*00,10,24*00)
    [TestCase(315, "ce51254f812107b91727838b619d5c4f17fc2c3c9a95233a")]
    // Set 3, vector #316: message = 512-bit string with a single 1-bit at bit position 316 (39*00,08,24*00)
    [TestCase(316, "89f63c422bb85635f432d4a6dc9f940d79e0b5e111a24f4e")]
    // Set 3, vector #317: message = 512-bit string with a single 1-bit at bit position 317 (39*00,04,24*00)
    [TestCase(317, "999534c4b3b25f32fff05b893f4e26cf8f1819fcb5b908c1")]
    // Set 3, vector #318: message = 512-bit string with a single 1-bit at bit position 318 (39*00,02,24*00)
    [TestCase(318, "7faacb92fefd12045c77b4180ea95ee7e1775703e7bb4c3e")]
    // Set 3, vector #319: message = 512-bit string with a single 1-bit at bit position 319 (39*00,01,24*00)
    [TestCase(319, "2bfead2b7e1c6bb0f47aefb9909e3ed961efb39a29794515")]
    // Set 3, vector #320: message = 512-bit string with a single 1-bit at bit position 320 (40*00,80,23*00)
    [TestCase(320, "a52ae6d0221773e42fb042b7830d28a73a590562c38c802b")]
    // Set 3, vector #321: message = 512-bit string with a single 1-bit at bit position 321 (40*00,40,23*00)
    [TestCase(321, "5b3007dfb62b78955620a0f17f58b6fe55b360c0f7a9f4c3")]
    // Set 3, vector #322: message = 512-bit string with a single 1-bit at bit position 322 (40*00,20,23*00)
    [TestCase(322, "77883951f130ba75fed13621dc61bb766e475db7751b0d3b")]
    // Set 3, vector #323: message = 512-bit string with a single 1-bit at bit position 323 (40*00,10,23*00)
    [TestCase(323, "297deb90367720058318c994c0382b83d182110797a29a53")]
    // Set 3, vector #324: message = 512-bit string with a single 1-bit at bit position 324 (40*00,08,23*00)
    [TestCase(324, "0ba968080d4608c3bfbe43682cbbd63f246f866ab0a0070c")]
    // Set 3, vector #325: message = 512-bit string with a single 1-bit at bit position 325 (40*00,04,23*00)
    [TestCase(325, "328f20cdffd905862a11f70b6fdb4803133cce8abb8d2b73")]
    // Set 3, vector #326: message = 512-bit string with a single 1-bit at bit position 326 (40*00,02,23*00)
    [TestCase(326, "74ac023139cf3557f49e2f8a674ad0857aeeb9eba3c1985c")]
    // Set 3, vector #327: message = 512-bit string with a single 1-bit at bit position 327 (40*00,01,23*00)
    [TestCase(327, "bd588f19dc358dc37450a6689e4d7da413206159f3dd2a4d")]
    // Set 3, vector #328: message = 512-bit string with a single 1-bit at bit position 328 (41*00,80,22*00)
    [TestCase(328, "db626f5040af44803156ff86860a1367b1b644b021c15460")]
    // Set 3, vector #329: message = 512-bit string with a single 1-bit at bit position 329 (41*00,40,22*00)
    [TestCase(329, "ade8785f2f65b67ed1740f8693c5a1cb3bfee9e3b211b83d")]
    // Set 3, vector #330: message = 512-bit string with a single 1-bit at bit position 330 (41*00,20,22*00)
    [TestCase(330, "d08599e7444393a3c5ff2493e1b6647b297708919163e05b")]
    // Set 3, vector #331: message = 512-bit string with a single 1-bit at bit position 331 (41*00,10,22*00)
    [TestCase(331, "8aa57d3cccb899cc92a44ace801f54a13e60a45bfdfe7d30")]
    // Set 3, vector #332: message = 512-bit string with a single 1-bit at bit position 332 (41*00,08,22*00)
    [TestCase(332, "3415a0699a0d14dbbbb2280a9c8e3c91b954b769ce606362")]
    // Set 3, vector #333: message = 512-bit string with a single 1-bit at bit position 333 (41*00,04,22*00)
    [TestCase(333, "ead03b5acc5c86fc8672ae14330bf93a9489a5017d3b9354")]
    // Set 3, vector #334: message = 512-bit string with a single 1-bit at bit position 334 (41*00,02,22*00)
    [TestCase(334, "7abe3b7fd5804a23b937c0ef5add8869188bf842f68d21f5")]
    // Set 3, vector #335: message = 512-bit string with a single 1-bit at bit position 335 (41*00,01,22*00)
    [TestCase(335, "739004f8fc7577d0ba954187f300e441f4a99f62e0f3c367")]
    // Set 3, vector #336: message = 512-bit string with a single 1-bit at bit position 336 (42*00,80,21*00)
    [TestCase(336, "30d99cb386570f45b8f0eb75868e8ea9ec7dbb04c26d8fea")]
    // Set 3, vector #337: message = 512-bit string with a single 1-bit at bit position 337 (42*00,40,21*00)
    [TestCase(337, "7278f6e780965fb5c02ac4ac24bd2020d2439623eeb901c8")]
    // Set 3, vector #338: message = 512-bit string with a single 1-bit at bit position 338 (42*00,20,21*00)
    [TestCase(338, "93e7e84b803152ce17491b9b9dc6502041da4d56c636b4a7")]
    // Set 3, vector #339: message = 512-bit string with a single 1-bit at bit position 339 (42*00,10,21*00)
    [TestCase(339, "32d63f3c642173bde55c2a7e8bb6c942420c309db2e7210a")]
    // Set 3, vector #340: message = 512-bit string with a single 1-bit at bit position 340 (42*00,08,21*00)
    [TestCase(340, "cecc92727aaee2fa74b90aa728f0d3f0fc5e8a42df283713")]
    // Set 3, vector #341: message = 512-bit string with a single 1-bit at bit position 341 (42*00,04,21*00)
    [TestCase(341, "51437ced5761bc3fcf29fde5877675b5dccabc85bc2279b8")]
    // Set 3, vector #342: message = 512-bit string with a single 1-bit at bit position 342 (42*00,02,21*00)
    [TestCase(342, "f6a494d7241543cbfe2bb3c68f2da9fd9915bf0a14bf82f4")]
    // Set 3, vector #343: message = 512-bit string with a single 1-bit at bit position 343 (42*00,01,21*00)
    [TestCase(343, "dd8be4ed5ffcf836c977352ecd2cf689bd94f9cf0eb66eb4")]
    // Set 3, vector #344: message = 512-bit string with a single 1-bit at bit position 344 (43*00,80,20*00)
    [TestCase(344, "1ef1b22652b07e0039dc257b30e88a2fa5d3fc64c79c741c")]
    // Set 3, vector #345: message = 512-bit string with a single 1-bit at bit position 345 (43*00,40,20*00)
    [TestCase(345, "775e4b0447afd1c960320c042ef2ab6c879088956435872e")]
    // Set 3, vector #346: message = 512-bit string with a single 1-bit at bit position 346 (43*00,20,20*00)
    [TestCase(346, "a40fb52c188aac639cf9ece72b978c812ca7991997ccc3d0")]
    // Set 3, vector #347: message = 512-bit string with a single 1-bit at bit position 347 (43*00,10,20*00)
    [TestCase(347, "f6f305d3aca46cefda5fcf420b49c9c13f14c3247e4214ab")]
    // Set 3, vector #348: message = 512-bit string with a single 1-bit at bit position 348 (43*00,08,20*00)
    [TestCase(348, "2a5611447591a609bedb9b99af030d1548c25c1090fb7252")]
    // Set 3, vector #349: message = 512-bit string with a single 1-bit at bit position 349 (43*00,04,20*00)
    [TestCase(349, "6bb8bf7cf510df644ea1771146ec6e943e26598734bb2022")]
    // Set 3, vector #350: message = 512-bit string with a single 1-bit at bit position 350 (43*00,02,20*00)
    [TestCase(350, "8508f80824415d97e468b19ea305b0473a915b996dc83a31")]
    // Set 3, vector #351: message = 512-bit string with a single 1-bit at bit position 351 (43*00,01,20*00)
    [TestCase(351, "8814ee7a02164290eb431e70d50490dc2313bd30eb479857")]
    // Set 3, vector #352: message = 512-bit string with a single 1-bit at bit position 352 (44*00,80,19*00)
    [TestCase(352, "efd4a311c5f5093ab23f2c775577eeee230643a75f7938c6")]
    // Set 3, vector #353: message = 512-bit string with a single 1-bit at bit position 353 (44*00,40,19*00)
    [TestCase(353, "6fa980de170e4708f4f59ba46de0ea340bc61c540b0d12bd")]
    // Set 3, vector #354: message = 512-bit string with a single 1-bit at bit position 354 (44*00,20,19*00)
    [TestCase(354, "c699821c7e342804278ca77879ffb9332f274530c673385f")]
    // Set 3, vector #355: message = 512-bit string with a single 1-bit at bit position 355 (44*00,10,19*00)
    [TestCase(355, "fcfa7ba4fe1736ca672914ac98905fcf235cb82f10be9981")]
    // Set 3, vector #356: message = 512-bit string with a single 1-bit at bit position 356 (44*00,08,19*00)
    [TestCase(356, "bb1dc4caa892b46d15c44125dedf64c63ec4de5b807f93df")]
    // Set 3, vector #357: message = 512-bit string with a single 1-bit at bit position 357 (44*00,04,19*00)
    [TestCase(357, "520f25feec8d698d31c164d291a54b906564a75b7b693239")]
    // Set 3, vector #358: message = 512-bit string with a single 1-bit at bit position 358 (44*00,02,19*00)
    [TestCase(358, "772cb58b4086454862b813ab25ea5e33be530d3df48f8bd5")]
    // Set 3, vector #359: message = 512-bit string with a single 1-bit at bit position 359 (44*00,01,19*00)
    [TestCase(359, "cbdbbf709ade1701abda7a258528d675b505678e6b643fdd")]
    // Set 3, vector #360: message = 512-bit string with a single 1-bit at bit position 360 (45*00,80,18*00)
    [TestCase(360, "a16cec411677f88c1f751442bcdbc9f013aa1f4e829cfca8")]
    // Set 3, vector #361: message = 512-bit string with a single 1-bit at bit position 361 (45*00,40,18*00)
    [TestCase(361, "9da04a1ef52ddf86660b9ea7d8af385bbe6369b10af2f3b3")]
    // Set 3, vector #362: message = 512-bit string with a single 1-bit at bit position 362 (45*00,20,18*00)
    [TestCase(362, "049f7036f40fb51260e4b8cb0696ea03d375b401ced3e2c7")]
    // Set 3, vector #363: message = 512-bit string with a single 1-bit at bit position 363 (45*00,10,18*00)
    [TestCase(363, "eeb8208784c4c65da497729c948063bd9f51fe5c026cbc8b")]
    // Set 3, vector #364: message = 512-bit string with a single 1-bit at bit position 364 (45*00,08,18*00)
    [TestCase(364, "f39ba71dfad235c2e0cc8bbae4cd8d5d1eee9247086ecaee")]
    // Set 3, vector #365: message = 512-bit string with a single 1-bit at bit position 365 (45*00,04,18*00)
    [TestCase(365, "8372d7953f7697be48661e3718196082b06eb448edf3d839")]
    // Set 3, vector #366: message = 512-bit string with a single 1-bit at bit position 366 (45*00,02,18*00)
    [TestCase(366, "d41785ade9e2ffcaa5b9d44613cd23cd9c3a519cd9c89bed")]
    // Set 3, vector #367: message = 512-bit string with a single 1-bit at bit position 367 (45*00,01,18*00)
    [TestCase(367, "620d6396a467cb957740b85d5d51e53279df78d56d6ce8b6")]
    // Set 3, vector #368: message = 512-bit string with a single 1-bit at bit position 368 (46*00,80,17*00)
    [TestCase(368, "89905029ef0112631ed9dfdeb63ba26235b822022b686d59")]
    // Set 3, vector #369: message = 512-bit string with a single 1-bit at bit position 369 (46*00,40,17*00)
    [TestCase(369, "51ad7f7d9611ed7c24a84525832a2f8cfab80f907c02533e")]
    // Set 3, vector #370: message = 512-bit string with a single 1-bit at bit position 370 (46*00,20,17*00)
    [TestCase(370, "c645e4cf66da4b343fc0e9221b4616e8cae1e65e50195e64")]
    // Set 3, vector #371: message = 512-bit string with a single 1-bit at bit position 371 (46*00,10,17*00)
    [TestCase(371, "38eb1aaa6cebbe8a21ebbb9c0976d29f4089ee47ed1d1f4e")]
    // Set 3, vector #372: message = 512-bit string with a single 1-bit at bit position 372 (46*00,08,17*00)
    [TestCase(372, "edf66f50cd0f54fb3094e3412e28177a53b1ce56d0fde4e8")]
    // Set 3, vector #373: message = 512-bit string with a single 1-bit at bit position 373 (46*00,04,17*00)
    [TestCase(373, "11cd219a1e03532d2d4d61f1563c2aaa8a1586736feb5ca0")]
    // Set 3, vector #374: message = 512-bit string with a single 1-bit at bit position 374 (46*00,02,17*00)
    [TestCase(374, "01d50b226a3517a3dce79495fe1410e7ab6feeaf8fa24bb7")]
    // Set 3, vector #375: message = 512-bit string with a single 1-bit at bit position 375 (46*00,01,17*00)
    [TestCase(375, "f981d517f259b363a945d2d19447378649e597a37641b911")]
    // Set 3, vector #376: message = 512-bit string with a single 1-bit at bit position 376 (47*00,80,16*00)
    [TestCase(376, "b36a8bb7e4018adb5dc72b4961501f9a5ad5931f5e97a6d6")]
    // Set 3, vector #377: message = 512-bit string with a single 1-bit at bit position 377 (47*00,40,16*00)
    [TestCase(377, "d78d1e9d4682a0777a6ec0d8c2f165cab925966650937f89")]
    // Set 3, vector #378: message = 512-bit string with a single 1-bit at bit position 378 (47*00,20,16*00)
    [TestCase(378, "2f6d9783d5bf5976dcc31c7f00b9fcd04b6c16be92417c9b")]
    // Set 3, vector #379: message = 512-bit string with a single 1-bit at bit position 379 (47*00,10,16*00)
    [TestCase(379, "22b9f7c41fce5a4638d6e6c61265b58d18c2d5fbbe33e9f4")]
    // Set 3, vector #380: message = 512-bit string with a single 1-bit at bit position 380 (47*00,08,16*00)
    [TestCase(380, "37b7ba6658f835d817cb114d06c197d23c47708352eac551")]
    // Set 3, vector #381: message = 512-bit string with a single 1-bit at bit position 381 (47*00,04,16*00)
    [TestCase(381, "d8e97c4a5f14a1f595c041d0ed59c4d4631e7ab673484824")]
    // Set 3, vector #382: message = 512-bit string with a single 1-bit at bit position 382 (47*00,02,16*00)
    [TestCase(382, "ac782146178a613b3fea97dbf2018a6c7e1ee3789bbe2a51")]
    // Set 3, vector #383: message = 512-bit string with a single 1-bit at bit position 383 (47*00,01,16*00)
    [TestCase(383, "11fd098f69ca3be809474769c7dc6664a37aa26358a1ef08")]
    // Set 3, vector #384: message = 512-bit string with a single 1-bit at bit position 384 (48*00,80,15*00)
    [TestCase(384, "93856cbbe6404b2ef9d4240556810833c73d6d049fca47bb")]
    // Set 3, vector #385: message = 512-bit string with a single 1-bit at bit position 385 (48*00,40,15*00)
    [TestCase(385, "c8466665ea45ce4cfd88f819d5c639777640b84d3d60c4bf")]
    // Set 3, vector #386: message = 512-bit string with a single 1-bit at bit position 386 (48*00,20,15*00)
    [TestCase(386, "9b4834f18ed69d519d497ad84204bcb9d749f122a86206f1")]
    // Set 3, vector #387: message = 512-bit string with a single 1-bit at bit position 387 (48*00,10,15*00)
    [TestCase(387, "7571a4b267eb04e445803700db6a72242e1de16b1677c410")]
    // Set 3, vector #388: message = 512-bit string with a single 1-bit at bit position 388 (48*00,08,15*00)
    [TestCase(388, "2a6518af7d1c26f81852cabd90366371783be49e94bea42f")]
    // Set 3, vector #389: message = 512-bit string with a single 1-bit at bit position 389 (48*00,04,15*00)
    [TestCase(389, "aebdee389cee275743fd1dfe10716da734049874700d55c1")]
    // Set 3, vector #390: message = 512-bit string with a single 1-bit at bit position 390 (48*00,02,15*00)
    [TestCase(390, "8ef1808d19882ccb413f4b432918984bfe61d3419999642e")]
    // Set 3, vector #391: message = 512-bit string with a single 1-bit at bit position 391 (48*00,01,15*00)
    [TestCase(391, "26b8cc222aa5c53969d3db6da64743b71063ae978e1f5899")]
    // Set 3, vector #392: message = 512-bit string with a single 1-bit at bit position 392 (49*00,80,14*00)
    [TestCase(392, "2b8fa32b543ed0e1a8eed1165806602675d21d4a330aacd5")]
    // Set 3, vector #393: message = 512-bit string with a single 1-bit at bit position 393 (49*00,40,14*00)
    [TestCase(393, "7bbd8eb068f2efb116ac6ef6fe80bfb0e8023702d17efa6e")]
    // Set 3, vector #394: message = 512-bit string with a single 1-bit at bit position 394 (49*00,20,14*00)
    [TestCase(394, "344265dd1feee145a37f268ef0877581998cf323cfececca")]
    // Set 3, vector #395: message = 512-bit string with a single 1-bit at bit position 395 (49*00,10,14*00)
    [TestCase(395, "9b606437205bd1db249d3566d7aee9d289c9cfd0d57fd058")]
    // Set 3, vector #396: message = 512-bit string with a single 1-bit at bit position 396 (49*00,08,14*00)
    [TestCase(396, "c28d239c59bd76719345840e7c491748fae7fcbc5eea6c51")]
    // Set 3, vector #397: message = 512-bit string with a single 1-bit at bit position 397 (49*00,04,14*00)
    [TestCase(397, "bd1efd0cfd6283acd2a95b1dae33acc47a14d21ae3a74df1")]
    // Set 3, vector #398: message = 512-bit string with a single 1-bit at bit position 398 (49*00,02,14*00)
    [TestCase(398, "b0eee8e5a9256a73a98b641f3d29092d2f1f1b75509f5455")]
    // Set 3, vector #399: message = 512-bit string with a single 1-bit at bit position 399 (49*00,01,14*00)
    [TestCase(399, "c46b3eb0f3b3c6d61cf0e5a263d4499a91d68055b1eb4996")]
    // Set 3, vector #400: message = 512-bit string with a single 1-bit at bit position 400 (50*00,80,13*00)
    [TestCase(400, "c14215e03d57e2d109d88f48500f0d2332a819f1716d8885")]
    // Set 3, vector #401: message = 512-bit string with a single 1-bit at bit position 401 (50*00,40,13*00)
    [TestCase(401, "dd38aba719eeb2b7b78dd4455ab2df07a5da8608bc8250ec")]
    // Set 3, vector #402: message = 512-bit string with a single 1-bit at bit position 402 (50*00,20,13*00)
    [TestCase(402, "1175351a36f8f2769ba8a206185c10b241189fa4d6220c83")]
    // Set 3, vector #403: message = 512-bit string with a single 1-bit at bit position 403 (50*00,10,13*00)
    [TestCase(403, "208dc327bc1be3b55efdefef89776da5ea979ca479cc970c")]
    // Set 3, vector #404: message = 512-bit string with a single 1-bit at bit position 404 (50*00,08,13*00)
    [TestCase(404, "ad80043313c929a421495430561c49f0613c195d3578b518")]
    // Set 3, vector #405: message = 512-bit string with a single 1-bit at bit position 405 (50*00,04,13*00)
    [TestCase(405, "8384691a0dcadd919ab610d69a4c478a582525d5c48b7f17")]
    // Set 3, vector #406: message = 512-bit string with a single 1-bit at bit position 406 (50*00,02,13*00)
    [TestCase(406, "2ff93d872e9e6ae1783c0ef5b1ab9510050f0276563ba02f")]
    // Set 3, vector #407: message = 512-bit string with a single 1-bit at bit position 407 (50*00,01,13*00)
    [TestCase(407, "d3c7b2d23986e191d95b19810843b63360578024f3272da9")]
    // Set 3, vector #408: message = 512-bit string with a single 1-bit at bit position 408 (51*00,80,12*00)
    [TestCase(408, "29f56fa57392ff312289df4a88c718fa56d2c3357fe6d0d8")]
    // Set 3, vector #409: message = 512-bit string with a single 1-bit at bit position 409 (51*00,40,12*00)
    [TestCase(409, "175884c528d5584ef0e0aab61660eb9684242f00f6911a24")]
    // Set 3, vector #410: message = 512-bit string with a single 1-bit at bit position 410 (51*00,20,12*00)
    [TestCase(410, "f5d5ee0bfbf2186bd6ce3c63a9e19852eff62d39e8215068")]
    // Set 3, vector #411: message = 512-bit string with a single 1-bit at bit position 411 (51*00,10,12*00)
    [TestCase(411, "6712197f2d9e424139c93292e9b684a11579bad5546a9f99")]
    // Set 3, vector #412: message = 512-bit string with a single 1-bit at bit position 412 (51*00,08,12*00)
    [TestCase(412, "edafe550b5634a040e23a008dd3b15c476907b3cd596725b")]
    // Set 3, vector #413: message = 512-bit string with a single 1-bit at bit position 413 (51*00,04,12*00)
    [TestCase(413, "230ec8b2ddce48bb1ed8928509ce6659981db303813c7031")]
    // Set 3, vector #414: message = 512-bit string with a single 1-bit at bit position 414 (51*00,02,12*00)
    [TestCase(414, "02371a2ca23f8781dccba0672c979ebf0ea8f17f4caab443")]
    // Set 3, vector #415: message = 512-bit string with a single 1-bit at bit position 415 (51*00,01,12*00)
    [TestCase(415, "e0efb4ce4025cd25c760f9e822f954d6b38319e71abed25e")]
    // Set 3, vector #416: message = 512-bit string with a single 1-bit at bit position 416 (52*00,80,11*00)
    [TestCase(416, "2030785cc6d18999182f7b6a9bca9f72f86829f89b306c37")]
    // Set 3, vector #417: message = 512-bit string with a single 1-bit at bit position 417 (52*00,40,11*00)
    [TestCase(417, "3490ebcd433d9fda74eaad97469345846e190540c6d82642")]
    // Set 3, vector #418: message = 512-bit string with a single 1-bit at bit position 418 (52*00,20,11*00)
    [TestCase(418, "a9c3e5ab60f1666619a899b8f3ac2370a5bf2298b99badbb")]
    // Set 3, vector #419: message = 512-bit string with a single 1-bit at bit position 419 (52*00,10,11*00)
    [TestCase(419, "804320365682196340806665dc55299041d3bd85728ba0f2")]
    // Set 3, vector #420: message = 512-bit string with a single 1-bit at bit position 420 (52*00,08,11*00)
    [TestCase(420, "53a2df8b0c83c7120be2a9608f1b5a4528befec9d7970487")]
    // Set 3, vector #421: message = 512-bit string with a single 1-bit at bit position 421 (52*00,04,11*00)
    [TestCase(421, "2bcd607d529b39e1429f0c54b94ed78f826389086c7739c8")]
    // Set 3, vector #422: message = 512-bit string with a single 1-bit at bit position 422 (52*00,02,11*00)
    [TestCase(422, "0c466a6acfa584d239367547536323a32715d0dbb5867b0e")]
    // Set 3, vector #423: message = 512-bit string with a single 1-bit at bit position 423 (52*00,01,11*00)
    [TestCase(423, "2fc3ea605a33ac26e78d8ca19f98ce7b5827e62961d89212")]
    // Set 3, vector #424: message = 512-bit string with a single 1-bit at bit position 424 (53*00,80,10*00)
    [TestCase(424, "8761107dc3785dbf710bbbede5feabab6f175a5ecfa961b3")]
    // Set 3, vector #425: message = 512-bit string with a single 1-bit at bit position 425 (53*00,40,10*00)
    [TestCase(425, "f123f30881ec794674403328e3ce7c80bc95dac12d7b360b")]
    // Set 3, vector #426: message = 512-bit string with a single 1-bit at bit position 426 (53*00,20,10*00)
    [TestCase(426, "341c9dadb601f2781f6abeb933b73aad103a81e8d96f6730")]
    // Set 3, vector #427: message = 512-bit string with a single 1-bit at bit position 427 (53*00,10,10*00)
    [TestCase(427, "38e53597534ccf0e60da817c62924453e193d61861043244")]
    // Set 3, vector #428: message = 512-bit string with a single 1-bit at bit position 428 (53*00,08,10*00)
    [TestCase(428, "3df84cc5edc3d732948be841302b9ab708f5af33dc537a31")]
    // Set 3, vector #429: message = 512-bit string with a single 1-bit at bit position 429 (53*00,04,10*00)
    [TestCase(429, "b546891818224b14e90827757de18babd71449e57f8fcff1")]
    // Set 3, vector #430: message = 512-bit string with a single 1-bit at bit position 430 (53*00,02,10*00)
    [TestCase(430, "a7d6e7a48c1c14cd8dc58d7efcd4fc8d407f15a1d4aa41d5")]
    // Set 3, vector #431: message = 512-bit string with a single 1-bit at bit position 431 (53*00,01,10*00)
    [TestCase(431, "0b178b35a97c06d9d4d2a5838aa867bfdbdb36d674af33d0")]
    // Set 3, vector #432: message = 512-bit string with a single 1-bit at bit position 432 (54*00,80, 9*00)
    [TestCase(432, "8c22dfd72e5ecba3d0e0b54985d01223032939e7b7b33697")]
    // Set 3, vector #433: message = 512-bit string with a single 1-bit at bit position 433 (54*00,40, 9*00)
    [TestCase(433, "a52e67be70e116bdf6eb61ef225db94df06966203dfa2e31")]
    // Set 3, vector #434: message = 512-bit string with a single 1-bit at bit position 434 (54*00,20, 9*00)
    [TestCase(434, "4ab1b7bad46af64c8b6203a8889cf56a079f18f688790896")]
    // Set 3, vector #435: message = 512-bit string with a single 1-bit at bit position 435 (54*00,10, 9*00)
    [TestCase(435, "65d1a4bf8dba94c9752913a4c15fcfb7f18ccf257d48ded6")]
    // Set 3, vector #436: message = 512-bit string with a single 1-bit at bit position 436 (54*00,08, 9*00)
    [TestCase(436, "090cfb92322d482d9d8aaff716f10fdb491be0faf50c784f")]
    // Set 3, vector #437: message = 512-bit string with a single 1-bit at bit position 437 (54*00,04, 9*00)
    [TestCase(437, "94f1f66fb01d719f04d36ca30287f7e534dc31b0d91ce1fe")]
    // Set 3, vector #438: message = 512-bit string with a single 1-bit at bit position 438 (54*00,02, 9*00)
    [TestCase(438, "d8689d811424a59b870f84d11bfa1d202bf57896154405b6")]
    // Set 3, vector #439: message = 512-bit string with a single 1-bit at bit position 439 (54*00,01, 9*00)
    [TestCase(439, "d7f2171f5b7523c54b4d1a81bb6048c99ced1e15087a9c49")]
    // Set 3, vector #440: message = 512-bit string with a single 1-bit at bit position 440 (55*00,80, 8*00)
    [TestCase(440, "94dc8f6aaad2a07ca81191b613291eb06eec66a1b628f9cc")]
    // Set 3, vector #441: message = 512-bit string with a single 1-bit at bit position 441 (55*00,40, 8*00)
    [TestCase(441, "534d75114eb28dfe082bba4285ed30e55cbe4864278ff182")]
    // Set 3, vector #442: message = 512-bit string with a single 1-bit at bit position 442 (55*00,20, 8*00)
    [TestCase(442, "f5971c8523421b68bc3d9fca5adc5d2c76cd0c3797232950")]
    // Set 3, vector #443: message = 512-bit string with a single 1-bit at bit position 443 (55*00,10, 8*00)
    [TestCase(443, "d274b834360952a27265c12c2b70623cdcb69c4815b8ad9e")]
    // Set 3, vector #444: message = 512-bit string with a single 1-bit at bit position 444 (55*00,08, 8*00)
    [TestCase(444, "d25074898e465f024b7d5aa542575176b885998694bff162")]
    // Set 3, vector #445: message = 512-bit string with a single 1-bit at bit position 445 (55*00,04, 8*00)
    [TestCase(445, "100b09b1a2778e07f0dee2e6dfb28d032fa35d7ebab2e87a")]
    // Set 3, vector #446: message = 512-bit string with a single 1-bit at bit position 446 (55*00,02, 8*00)
    [TestCase(446, "96fe586bd7d472ffa884c5724561d517c1126957fb190096")]
    // Set 3, vector #447: message = 512-bit string with a single 1-bit at bit position 447 (55*00,01, 8*00)
    [TestCase(447, "45ee36af320341688173d7c41a7615bccd0a431f834efd18")]
    // Set 3, vector #448: message = 512-bit string with a single 1-bit at bit position 448 (56*00,80, 7*00)
    [TestCase(448, "f73847aeb45d714cc5756dbdee00a9e580ef91101ac8fe64")]
    // Set 3, vector #449: message = 512-bit string with a single 1-bit at bit position 449 (56*00,40, 7*00)
    [TestCase(449, "30a56e8b8cdad753a854a1be4b61db04f303b6cfd0d76522")]
    // Set 3, vector #450: message = 512-bit string with a single 1-bit at bit position 450 (56*00,20, 7*00)
    [TestCase(450, "1badacf65a1f790b448df08a100e66cdb8b404ddc7865016")]
    // Set 3, vector #451: message = 512-bit string with a single 1-bit at bit position 451 (56*00,10, 7*00)
    [TestCase(451, "d0da13aa2afc006a97c537541b505b96ce798bddc07b9d6d")]
    // Set 3, vector #452: message = 512-bit string with a single 1-bit at bit position 452 (56*00,08, 7*00)
    [TestCase(452, "fb4170aa2dbaa3844fd8485d4325be987e2e589b58ab3b80")]
    // Set 3, vector #453: message = 512-bit string with a single 1-bit at bit position 453 (56*00,04, 7*00)
    [TestCase(453, "50a0fe8090a0aa2ea503cd40dbe894004852584fde11e3e2")]
    // Set 3, vector #454: message = 512-bit string with a single 1-bit at bit position 454 (56*00,02, 7*00)
    [TestCase(454, "f6311445087c56c3ca179ef211fd32762134edc910d9270b")]
    // Set 3, vector #455: message = 512-bit string with a single 1-bit at bit position 455 (56*00,01, 7*00)
    [TestCase(455, "a292f008a7bdf88e61ff866269a6d6f6ac9a81f706d57c27")]
    // Set 3, vector #456: message = 512-bit string with a single 1-bit at bit position 456 (57*00,80, 6*00)
    [TestCase(456, "700c29cf917f3634215c58b9b3b9c147fc0aea52c05b2841")]
    // Set 3, vector #457: message = 512-bit string with a single 1-bit at bit position 457 (57*00,40, 6*00)
    [TestCase(457, "2071c5313b0ea39ecc258ac29ed6e6ca8e0511c726a528a9")]
    // Set 3, vector #458: message = 512-bit string with a single 1-bit at bit position 458 (57*00,20, 6*00)
    [TestCase(458, "ac6f08712123ff72e9c04d1c5c343bc2a356dbee9223b8e8")]
    // Set 3, vector #459: message = 512-bit string with a single 1-bit at bit position 459 (57*00,10, 6*00)
    [TestCase(459, "01f46a7935579b7a7f5cdd00b5e7f1d62c37726f4216dc1d")]
    // Set 3, vector #460: message = 512-bit string with a single 1-bit at bit position 460 (57*00,08, 6*00)
    [TestCase(460, "820320bbb243e30fe35395fbfaf46a5c8c0ca41e4b48a80b")]
    // Set 3, vector #461: message = 512-bit string with a single 1-bit at bit position 461 (57*00,04, 6*00)
    [TestCase(461, "4b3365b4af9e0c1ab703f297ecb82f9db6ed44819dbc72f8")]
    // Set 3, vector #462: message = 512-bit string with a single 1-bit at bit position 462 (57*00,02, 6*00)
    [TestCase(462, "df69d9a819c4e27ed1b7d66678fdebd8bbd1747f892d2b55")]
    // Set 3, vector #463: message = 512-bit string with a single 1-bit at bit position 463 (57*00,01, 6*00)
    [TestCase(463, "c0f17faf958767c65eba2f68ee245205cb1bb73290aacab6")]
    // Set 3, vector #464: message = 512-bit string with a single 1-bit at bit position 464 (58*00,80, 5*00)
    [TestCase(464, "d62c3ebc661115cde4f4bd646d745adb7225304d2712837d")]
    // Set 3, vector #465: message = 512-bit string with a single 1-bit at bit position 465 (58*00,40, 5*00)
    [TestCase(465, "37e9a837e07b12281f4740d8353dd6008a077f6ef51978b9")]
    // Set 3, vector #466: message = 512-bit string with a single 1-bit at bit position 466 (58*00,20, 5*00)
    [TestCase(466, "9826470a5abee6ee66bb799c9a9206703174ab77aa6223a4")]
    // Set 3, vector #467: message = 512-bit string with a single 1-bit at bit position 467 (58*00,10, 5*00)
    [TestCase(467, "506c60eac24c18d955364759bd8cd522157ad658c7b1652e")]
    // Set 3, vector #468: message = 512-bit string with a single 1-bit at bit position 468 (58*00,08, 5*00)
    [TestCase(468, "110923f8a4e154057211f273fdaf0f565aad0a0962c4e08d")]
    // Set 3, vector #469: message = 512-bit string with a single 1-bit at bit position 469 (58*00,04, 5*00)
    [TestCase(469, "30ce0b97a6578ce2398bf04e63f78b2cab5dc97a140426ce")]
    // Set 3, vector #470: message = 512-bit string with a single 1-bit at bit position 470 (58*00,02, 5*00)
    [TestCase(470, "3ae75a6039177b44b18b2c02ee148388f93e6eb96a989d3d")]
    // Set 3, vector #471: message = 512-bit string with a single 1-bit at bit position 471 (58*00,01, 5*00)
    [TestCase(471, "0de8d7c180c5fb4e90ecf4165eecede97316170b7b00d681")]
    // Set 3, vector #472: message = 512-bit string with a single 1-bit at bit position 472 (59*00,80, 4*00)
    [TestCase(472, "a1ba31195ff34a411c5d9a72a84c83c7bd7c6c777fc7da4a")]
    // Set 3, vector #473: message = 512-bit string with a single 1-bit at bit position 473 (59*00,40, 4*00)
    [TestCase(473, "1d7295fe7b297d4b752159b7dd71483d53c7799ff82054e4")]
    // Set 3, vector #474: message = 512-bit string with a single 1-bit at bit position 474 (59*00,20, 4*00)
    [TestCase(474, "f0210f4416be56b157edc9a76684d1f1653efa6b7d06079b")]
    // Set 3, vector #475: message = 512-bit string with a single 1-bit at bit position 475 (59*00,10, 4*00)
    [TestCase(475, "311229d7c5aadf9caa0df39e441d4e119d0b3887194b9751")]
    // Set 3, vector #476: message = 512-bit string with a single 1-bit at bit position 476 (59*00,08, 4*00)
    [TestCase(476, "7e5e875547284ee4952c250da3bb4e3bbe59086fa638caae")]
    // Set 3, vector #477: message = 512-bit string with a single 1-bit at bit position 477 (59*00,04, 4*00)
    [TestCase(477, "890371d12af03062698c2f4f5f2d7272df652ee99c4233b3")]
    // Set 3, vector #478: message = 512-bit string with a single 1-bit at bit position 478 (59*00,02, 4*00)
    [TestCase(478, "bd3f48f09ab50132242f762a61904e945cd3628a925a8b82")]
    // Set 3, vector #479: message = 512-bit string with a single 1-bit at bit position 479 (59*00,01, 4*00)
    [TestCase(479, "6401c4ddcdd7441581aff57d13c1198fc2347d886d319fda")]
    // Set 3, vector #480: message = 512-bit string with a single 1-bit at bit position 480 (60*00,80, 3*00)
    [TestCase(480, "2446a367aabbdeba9efd1f8caa9805ec1a9b45200a90e2c1")]
    // Set 3, vector #481: message = 512-bit string with a single 1-bit at bit position 481 (60*00,40, 3*00)
    [TestCase(481, "37c1c64324d78e1f7549e6169fa66d492184f3a5a524810f")]
    // Set 3, vector #482: message = 512-bit string with a single 1-bit at bit position 482 (60*00,20, 3*00)
    [TestCase(482, "91a620e120ab9c4949c6d3e27a856f079f76da00d56c3a22")]
    // Set 3, vector #483: message = 512-bit string with a single 1-bit at bit position 483 (60*00,10, 3*00)
    [TestCase(483, "575c19c550408d8454650af1739812870e371ba8f34b6861")]
    // Set 3, vector #484: message = 512-bit string with a single 1-bit at bit position 484 (60*00,08, 3*00)
    [TestCase(484, "5ab6ff5b263acfab2013c3068c03a82979ea6db287a3ecdd")]
    // Set 3, vector #485: message = 512-bit string with a single 1-bit at bit position 485 (60*00,04, 3*00)
    [TestCase(485, "bb40e88e5da7d4b12356124d9ed74ba5283c502fc68b5a1b")]
    // Set 3, vector #486: message = 512-bit string with a single 1-bit at bit position 486 (60*00,02, 3*00)
    [TestCase(486, "cfec678b1cd75f4249d536c9399f11c12ce9938ee8cadcff")]
    // Set 3, vector #487: message = 512-bit string with a single 1-bit at bit position 487 (60*00,01, 3*00)
    [TestCase(487, "8a26e3715e0471dd3616a9e505f4c73722bb42fb233bf641")]
    // Set 3, vector #488: message = 512-bit string with a single 1-bit at bit position 488 (61*00,80, 2*00)
    [TestCase(488, "ed38e1aa4b73af6024471252f8102e77ecbf4bc315db1c31")]
    // Set 3, vector #489: message = 512-bit string with a single 1-bit at bit position 489 (61*00,40, 2*00)
    [TestCase(489, "4d5e37a37afc8c7dbbc25af2c6670ed2dafb56b5376e2550")]
    // Set 3, vector #490: message = 512-bit string with a single 1-bit at bit position 490 (61*00,20, 2*00)
    [TestCase(490, "958603bda98c29a87aedb0c1c8f559d161ea4fcbe9eed392")]
    // Set 3, vector #491: message = 512-bit string with a single 1-bit at bit position 491 (61*00,10, 2*00)
    [TestCase(491, "a7f58251627e2c4c82ed1afadb2fff3b3483cdc279117e1e")]
    // Set 3, vector #492: message = 512-bit string with a single 1-bit at bit position 492 (61*00,08, 2*00)
    [TestCase(492, "4b003f86da13c24e10041f934dc02eaa9e86c4200550de8f")]
    // Set 3, vector #493: message = 512-bit string with a single 1-bit at bit position 493 (61*00,04, 2*00)
    [TestCase(493, "6139ab107bcd192e8419e869f77738d2624ba81fd774828f")]
    // Set 3, vector #494: message = 512-bit string with a single 1-bit at bit position 494 (61*00,02, 2*00)
    [TestCase(494, "15e286064681ab50343cdfd1e178f6dad9071e3727997da1")]
    // Set 3, vector #495: message = 512-bit string with a single 1-bit at bit position 495 (61*00,01, 2*00)
    [TestCase(495, "95a26e99bffbb5d0027b380688d3e5c567454f4f2f283c41")]
    // Set 3, vector #496: message = 512-bit string with a single 1-bit at bit position 496 (62*00,80, 1*00)
    [TestCase(496, "45326511c3070ad878172a7da38d17ed65d17bffb0298058")]
    // Set 3, vector #497: message = 512-bit string with a single 1-bit at bit position 497 (62*00,40, 1*00)
    [TestCase(497, "c127e412181ef4734360466a38245409e44b2b208fff4d67")]
    // Set 3, vector #498: message = 512-bit string with a single 1-bit at bit position 498 (62*00,20, 1*00)
    [TestCase(498, "4c9a55b7bc50b8d7343f1ff351f13a89ca53e8ad2f056559")]
    // Set 3, vector #499: message = 512-bit string with a single 1-bit at bit position 499 (62*00,10, 1*00)
    [TestCase(499, "9b93df18074112c26fbeb1ea277070ef4d5a1778376dc12c")]
    // Set 3, vector #500: message = 512-bit string with a single 1-bit at bit position 500 (62*00,08, 1*00)
    [TestCase(500, "79ce5efd59a9a0adbc3661f278b3c540a0332a9e8fa30e07")]
    // Set 3, vector #501: message = 512-bit string with a single 1-bit at bit position 501 (62*00,04, 1*00)
    [TestCase(501, "886f0ad49176eaf30ea422cda7d1061af2d62da67c672407")]
    // Set 3, vector #502: message = 512-bit string with a single 1-bit at bit position 502 (62*00,02, 1*00)
    [TestCase(502, "54c7674dc49d49e63dd7296241c3f2f0b022bcc0451400f0")]
    // Set 3, vector #503: message = 512-bit string with a single 1-bit at bit position 503 (62*00,01, 1*00)
    [TestCase(503, "9dfc07c61179b9deea1d452d3073c2a12cb0342ec8fa25c1")]
    // Set 3, vector #504: message = 512-bit string with a single 1-bit at bit position 504 (63*00,80, 0*00)
    [TestCase(504, "e9c6e911956a0d7c3958f4e0252a4df98fae33afc834ea10")]
    // Set 3, vector #505: message = 512-bit string with a single 1-bit at bit position 505 (63*00,40, 0*00)
    [TestCase(505, "9db1556485b4c5c67fc532c4c6937afa3a889fdb09b055a7")]
    // Set 3, vector #506: message = 512-bit string with a single 1-bit at bit position 506 (63*00,20, 0*00)
    [TestCase(506, "5875a1a391dedd84155f3805a81ef68ad288a9e77deb4324")]
    // Set 3, vector #507: message = 512-bit string with a single 1-bit at bit position 507 (63*00,10, 0*00)
    [TestCase(507, "5da3fcd577895036d0ab8d6bc654c59e76c0312c81f3a374")]
    // Set 3, vector #508: message = 512-bit string with a single 1-bit at bit position 508 (63*00,08, 0*00)
    [TestCase(508, "3db3b9731e66fef6039a2723c7cd7814f2a5f8ed20807361")]
    // Set 3, vector #509: message = 512-bit string with a single 1-bit at bit position 509 (63*00,04, 0*00)
    [TestCase(509, "c784c70b8f431d8aea3f5adf2ba55ab4bec9c580558cd0bd")]
    // Set 3, vector #510: message = 512-bit string with a single 1-bit at bit position 510 (63*00,02, 0*00)
    [TestCase(510, "b256aa37a7da84f3599b338e2b853b92ecba5fde6901b620")]
    // Set 3, vector #511: message = 512-bit string with a single 1-bit at bit position 511 (63*00,01, 0*00)
    [TestCase(511, "1cdec1d10bd749090b1f491a4fc8e2f8b150d64f3215ce8f")]
    [Test]
    public void Set3_Single1Bit(int bitPosition, string expected)
    {
        byte[] input = new byte[64];
        input[bitPosition / 8] = (byte)(0x80 >> (bitPosition % 8));

        Assert.That(
            new Tiger().ComputeHash(input).ToHexString(),
            Is.EqualTo(expected));
    }

    // Set 4, vector #0: message=192 zero bits, hashed 100000 times
    [Test]
    public void Set4_Iterated100000Times()
    {
        byte[] input = new byte[24];
        byte[] hash = new Tiger().ComputeHash(input);

        Assert.That(
            hash.ToHexString(),
            Is.EqualTo("cdddcacfea7b70b485655ba3dc3f60dee4f6b8f861069e33"));

        for (int i = 1; i < 100_000; i++)
        {
            hash = new Tiger().ComputeHash(hash);
        }

        Assert.That(hash.ToHexString(), Is.EqualTo("35c4f594f7e827ffc68bfecebeda314edc6fe917bdf00b66"));
    }
}
