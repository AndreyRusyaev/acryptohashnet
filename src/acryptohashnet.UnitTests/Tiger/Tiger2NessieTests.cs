using NUnit.Framework;

namespace acryptohashnet.UnitTests;

/// <summary>
/// Tiger2 hashes validated against the official NESSIE test vectors
/// (tiger2-test-vectors-nessie-format.dat).
/// </summary>
[TestFixture]
public class Tiger2NessieTests
{
    // Set 1, vector #0: message="" (empty string)
    [TestCase("", "4441be75f6018773c206c22745374b924aa8313fef919f41")]
    // Set 1, vector #1: message="a"
    [TestCase("a", "67e6ae8e9e968999f70a23e72aeaa9251cbc7c78a7916636")]
    // Set 1, vector #2: message="abc"
    [TestCase("abc", "f68d7bc5af4b43a06e048d7829560d4a9415658bb0b1f3bf")]
    // Set 1, vector #3: message="message digest"
    [TestCase("message digest", "e29419a1b5fa259de8005e7de75078ea81a542ef2552462d")]
    // Set 1, vector #4: message="abcdefghijklmnopqrstuvwxyz"
    [TestCase("abcdefghijklmnopqrstuvwxyz", "f5b6b6a78c405c8547e91cd8624cb8be83fc804a474488fd")]
    // Set 1, vector #5: message="abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    [TestCase("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "a6737f3997e8fbb63d20d2df88f86376b5fe2d5ce36646a9")]
    // Set 1, vector #6: message="A...Za...z0...9" (ranges expanded)
    [TestCase("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "ea9ab6228cee7b51b77544fca6066c8cbb5bbae6319505cd")]
    // Set 1, vector #7: message=8 times "1234567890"
    [TestCase("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "d85278115329ebaa0eec85ecdc5396fda8aa3a5820942fff")]
    [Test]
    public void Set1_Strings(string input, string expected)
    {
        Assert.That(
            new Tiger2().ComputeHash(input.GetUtf8Bytes()).ToHexString(),
            Is.EqualTo(expected));
    }

    // Set 1, vector #8: message=1 million times "a"
    [Test]
    public void Set1_MillionTimesA()
    {
        string input = new string('a', 1_000_000);

        Assert.That(
            new Tiger2().ComputeHash(input.GetUtf8Bytes()).ToHexString(),
            Is.EqualTo("e068281f060f551628cc5715b9d0226796914d45f7717cf4"));
    }

    // Set 2 defines 1024 vectors, but only the 128 whose zero-bit count is a
    // multiple of 8 have a byte-array representation; the remaining 896 are not
    // covered here.
    // Set 2, vector #0: message = 0 zero bits
    [TestCase(0, "4441be75f6018773c206c22745374b924aa8313fef919f41")]
    // Set 2, vector #8: message = 8 zero bits
    [TestCase(8, "860f73a57072efacbbea35f7db67d97aa829c53463805093")]
    // Set 2, vector #16: message = 16 zero bits
    [TestCase(16, "46dcb92c4217c36222915c85bcde0eb0250a9b76c41cc9d2")]
    // Set 2, vector #24: message = 24 zero bits
    [TestCase(24, "834b5e6e248a6df4f35b363e29cfbe1d8cdce9ac55728649")]
    // Set 2, vector #32: message = 32 zero bits
    [TestCase(32, "79bc152719662ca815ee101856eaabed6bd2ecafaea2e21c")]
    // Set 2, vector #40: message = 40 zero bits
    [TestCase(40, "a8af6fb4b6ebbdb0c498471189422f2e3e82b9893b4e5260")]
    // Set 2, vector #48: message = 48 zero bits
    [TestCase(48, "b721e30c243329cfbe0e88dac6d0c1e75d1e21286086f667")]
    // Set 2, vector #56: message = 56 zero bits
    [TestCase(56, "085935327e118496d0e8ec8f1c1ff408a61358517862b603")]
    // Set 2, vector #64: message = 64 zero bits
    [TestCase(64, "f7eda67c1820a912b17948a82d29a32a6ea1d2ddf9ad0b73")]
    // Set 2, vector #72: message = 72 zero bits
    [TestCase(72, "cc2fda945a2ad33670d9a592e4aa66f42daf6ba7bfa7e1be")]
    // Set 2, vector #80: message = 80 zero bits
    [TestCase(80, "bc39a3520eb561062fcaff4088a0e57d8f9b82f6b9289086")]
    // Set 2, vector #88: message = 88 zero bits
    [TestCase(88, "8a87e97e7040b44cf412ee1168086055b8a04e54604d0db3")]
    // Set 2, vector #96: message = 96 zero bits
    [TestCase(96, "24ee19b808c497d9a7f49eeefccb8e627a52b9845fa6e004")]
    // Set 2, vector #104: message = 104 zero bits
    [TestCase(104, "ec33464f76cafad58e4be0049bde2aa5601382e31c39b116")]
    // Set 2, vector #112: message = 112 zero bits
    [TestCase(112, "1094bb827a477d8e33bc7e114afb3ed77d4c49a4a35c5375")]
    // Set 2, vector #120: message = 120 zero bits
    [TestCase(120, "345a07388a58f14e95c061285d16b073605e27aff9e91cbe")]
    // Set 2, vector #128: message = 128 zero bits
    [TestCase(128, "2134110b93b62f7507576d8677c46222bca4445f9dfdc31c")]
    // Set 2, vector #136: message = 136 zero bits
    [TestCase(136, "ae6f4f45c5c939540d60432cd39987a64adbd228cc2ebaa6")]
    // Set 2, vector #144: message = 144 zero bits
    [TestCase(144, "7cdf4c3c8f5169aa62fa312a4db5daaed2803c20fc36e5f5")]
    // Set 2, vector #152: message = 152 zero bits
    [TestCase(152, "ac1a1a6913c226b059b3611b28fe890ad5028bce2bf33c14")]
    // Set 2, vector #160: message = 160 zero bits
    [TestCase(160, "4fee743c75aa62c7c4e710564a888fbc68734c3ebb51ac78")]
    // Set 2, vector #168: message = 168 zero bits
    [TestCase(168, "15189d1d71e190d04fe1ed5fb133458e8dbfcd4914020cc1")]
    // Set 2, vector #176: message = 176 zero bits
    [TestCase(176, "4c4932bb1ca77261db48687f8bb6c8468c1d01d71c01cfdb")]
    // Set 2, vector #184: message = 184 zero bits
    [TestCase(184, "3f7831e25332d13a02995f8db2ae089c6f035af1da1b95f1")]
    // Set 2, vector #192: message = 192 zero bits
    [TestCase(192, "1de8974fa4cbe84a99fd35f7faf6f12ba07bcd6e4d8e745b")]
    // Set 2, vector #200: message = 200 zero bits
    [TestCase(200, "544991beefaab669fa6afbf8597394d7ad2ad303daf85d73")]
    // Set 2, vector #208: message = 208 zero bits
    [TestCase(208, "4ba213291aa1e44a2e66d24436b7856cbd8ff1c2826f3fe1")]
    // Set 2, vector #216: message = 216 zero bits
    [TestCase(216, "c567973d56223cd9c0fda8d0bc2962743d59aa041414f8b5")]
    // Set 2, vector #224: message = 224 zero bits
    [TestCase(224, "4206121fae2fb5ee369ce8eb37120feefacc2c9844b189e0")]
    // Set 2, vector #232: message = 232 zero bits
    [TestCase(232, "a2360abee1e8406365991104b6cb2e00839fd1c06b61c760")]
    // Set 2, vector #240: message = 240 zero bits
    [TestCase(240, "4fcc37082ed3d69441be59c426c3599f1871534309c72233")]
    // Set 2, vector #248: message = 248 zero bits
    [TestCase(248, "449a2219263f74aead15c56640055ea25aee053e13b767b2")]
    // Set 2, vector #256: message = 256 zero bits
    [TestCase(256, "74cef5f3b0115ca02529b2cd1a36f857372268ae5056cd23")]
    // Set 2, vector #264: message = 264 zero bits
    [TestCase(264, "a711eb9ce907453bf8d5b3cfbf7ecea152d65c1c5667ee3f")]
    // Set 2, vector #272: message = 272 zero bits
    [TestCase(272, "aa39290f5c02ed0a4d9f260d0cd59a3d675e2c566a9a1053")]
    // Set 2, vector #280: message = 280 zero bits
    [TestCase(280, "419cc09161fced7e02d7b6f48252214f5db436fb11afd4a1")]
    // Set 2, vector #288: message = 288 zero bits
    [TestCase(288, "c8e90705b01620a4de226f607c0facbf94ac731e78a311fb")]
    // Set 2, vector #296: message = 296 zero bits
    [TestCase(296, "0aa175c019c0900c385a67d03f284a0a5759b230dafa3afe")]
    // Set 2, vector #304: message = 304 zero bits
    [TestCase(304, "6767417b4771682ee98b85f81bdb9b4dbb309ef543d6385a")]
    // Set 2, vector #312: message = 312 zero bits
    [TestCase(312, "f400b5793f874cd8f4746ff967ebd721449bf15e2490678f")]
    // Set 2, vector #320: message = 320 zero bits
    [TestCase(320, "66650cd50761126b13aa900050b775f317380006abef4817")]
    // Set 2, vector #328: message = 328 zero bits
    [TestCase(328, "dcb0bdde24c4d3e4ad852dc722bf32eea460762d98d4bf56")]
    // Set 2, vector #336: message = 336 zero bits
    [TestCase(336, "d7f12d7b2e0c1812e3cdc3e8ceae7f0551dcb0a363ea457e")]
    // Set 2, vector #344: message = 344 zero bits
    [TestCase(344, "23103eea06d04f75bf15fbe372ceb215a5111cd3c9ae9563")]
    // Set 2, vector #352: message = 352 zero bits
    [TestCase(352, "7d87e57c0cc8066f20b426e9feca4abac8b72bf71d973a6f")]
    // Set 2, vector #360: message = 360 zero bits
    [TestCase(360, "adfe575245ffb4d1e3e46d4ca1cf7e13d0432297c6902acd")]
    // Set 2, vector #368: message = 368 zero bits
    [TestCase(368, "2453bb2a4d8b518d80688ca68deeb8bfa8287dfeec42f4a8")]
    // Set 2, vector #376: message = 376 zero bits
    [TestCase(376, "943ae9857efaefdcc7c79cc71151c060ff0380c9d5f7b383")]
    // Set 2, vector #384: message = 384 zero bits
    [TestCase(384, "6ec5f5f6ff63146b3a916258f1f6f496f2102d1350e9acb1")]
    // Set 2, vector #392: message = 392 zero bits
    [TestCase(392, "3685c2a29eadc567f970e2e653d217234b6a684c737253ea")]
    // Set 2, vector #400: message = 400 zero bits
    [TestCase(400, "2b302cf9a13cf45bd409d9540873b6ef51561374e045ba8b")]
    // Set 2, vector #408: message = 408 zero bits
    [TestCase(408, "81e798f5f0a167348efc5db29d2bb79989b2f3550c3f3c91")]
    // Set 2, vector #416: message = 416 zero bits
    [TestCase(416, "4d5b01d965fc43711ccc14b3e0d04fa621f664bc04112a69")]
    // Set 2, vector #424: message = 424 zero bits
    [TestCase(424, "027d91fb4a4cc6fcb40cbbdef286a95574153ed34b052d6c")]
    // Set 2, vector #432: message = 432 zero bits
    [TestCase(432, "44501323be786d3c812df2f2c3df803554e0eb6213e55f6e")]
    // Set 2, vector #440: message = 440 zero bits
    [TestCase(440, "f67d481b1789e12356fb1a503bdc210e1e9ae3a6c07de567")]
    // Set 2, vector #448: message = 448 zero bits
    [TestCase(448, "cc839979e0f6a04d6ef6f9db3fc74facd5de9c654f3fa2d6")]
    // Set 2, vector #456: message = 456 zero bits
    [TestCase(456, "b94a1d2bbc6f381709186812522aa17a76847fbd277dc3dc")]
    // Set 2, vector #464: message = 464 zero bits
    [TestCase(464, "74ab99c566748beb26cd30c4e4339a63bd6906fabcb8e47f")]
    // Set 2, vector #472: message = 472 zero bits
    [TestCase(472, "01ca39010817307f22a30c4edd0b9a3a96406cdc121d12fc")]
    // Set 2, vector #480: message = 480 zero bits
    [TestCase(480, "5e1429d2e56a48c8d371603ed62f0d09feb673a2d1f98f07")]
    // Set 2, vector #488: message = 488 zero bits
    [TestCase(488, "37d46fdd719a7c7f1e2afc182a0c21deb9cd233f54d2ea30")]
    // Set 2, vector #496: message = 496 zero bits
    [TestCase(496, "8d94836c9d6839540bdb486fad9db7b8b514812473e5967b")]
    // Set 2, vector #504: message = 504 zero bits
    [TestCase(504, "25b9983c329c8278136d6ad92d88a1ea53b11842ffeb93c6")]
    // Set 2, vector #512: message = 512 zero bits
    [TestCase(512, "9ae268e25c6f98e0d8aa9859aa81681e2aa1442708670f73")]
    // Set 2, vector #520: message = 520 zero bits
    [TestCase(520, "ab22b5a209953935b7f351b7dbba9ce30a48f2c6337d7bae")]
    // Set 2, vector #528: message = 528 zero bits
    [TestCase(528, "18f83f06a5390b5a93b55dc46970c08034a2d5cce36bb2d6")]
    // Set 2, vector #536: message = 536 zero bits
    [TestCase(536, "3e8389e30cf6e76ce8b558b6c028c85550632cfebce8ce6f")]
    // Set 2, vector #544: message = 544 zero bits
    [TestCase(544, "75b8306297a5b827d694daa19b4107fc1576c68b3ea4077c")]
    // Set 2, vector #552: message = 552 zero bits
    [TestCase(552, "3df6f716c474577ba71fb85f448da57a6b3d20778921d683")]
    // Set 2, vector #560: message = 560 zero bits
    [TestCase(560, "33a8c540edcaa0fe04e9b2ee87d81214cbd131a199fe269e")]
    // Set 2, vector #568: message = 568 zero bits
    [TestCase(568, "8d122827ac2ee1b94131b5c8197c4a39c5cb1f290c3a89d5")]
    // Set 2, vector #576: message = 576 zero bits
    [TestCase(576, "be2504779d4d26766e54c731134464a108034c76fcc0853d")]
    // Set 2, vector #584: message = 584 zero bits
    [TestCase(584, "fc1cd576dd600ce96085513df3d7bebe6cfa7f9da344f920")]
    // Set 2, vector #592: message = 592 zero bits
    [TestCase(592, "693034e12afe8d500607c27840c4a3344506755b3d104622")]
    // Set 2, vector #600: message = 600 zero bits
    [TestCase(600, "1853b3950b48d7b5825ca1b7308465ff35979e7c3c9d7e54")]
    // Set 2, vector #608: message = 608 zero bits
    [TestCase(608, "28ce25981fc0adfa4220279a44a4cee9c46d4cdd24d78d3f")]
    // Set 2, vector #616: message = 616 zero bits
    [TestCase(616, "0f8ca3dc424f4c17437af5331cd46b3014dee2519683e7e4")]
    // Set 2, vector #624: message = 624 zero bits
    [TestCase(624, "92fa6750d57c08340c98743b2e0bae08fa3ffedf93686301")]
    // Set 2, vector #632: message = 632 zero bits
    [TestCase(632, "c00be46ae2f0263cf34e803bf5fdc4aa3ed231fb94118354")]
    // Set 2, vector #640: message = 640 zero bits
    [TestCase(640, "247b4e3e34094900d5c000062603e09898674420ad9974b7")]
    // Set 2, vector #648: message = 648 zero bits
    [TestCase(648, "f79d1b25b5f1b304d58c6615100627689b15feff23ca8a53")]
    // Set 2, vector #656: message = 656 zero bits
    [TestCase(656, "b1da920e24c0d7d85ed9314e088b04b0858caa32434f975d")]
    // Set 2, vector #664: message = 664 zero bits
    [TestCase(664, "7a125e45a6ff84edb75a83c2e4083bccc97cdae60b381eb8")]
    // Set 2, vector #672: message = 672 zero bits
    [TestCase(672, "1104b961e3b8419aaee4deef255f444e01dbe4237f12c1c1")]
    // Set 2, vector #680: message = 680 zero bits
    [TestCase(680, "f552d82c775606941f3a7d5bcb6074df1b286a2a5fdbce81")]
    // Set 2, vector #688: message = 688 zero bits
    [TestCase(688, "1f7442e04bb38926d578bd7ad90aab2d63e16ab07793bd69")]
    // Set 2, vector #696: message = 696 zero bits
    [TestCase(696, "461636663fec9e11651350bc4a526f1e4008636dbaca2961")]
    // Set 2, vector #704: message = 704 zero bits
    [TestCase(704, "2217a8c2ef6e32cd1af2420139f2021fb9112cd0c1af2126")]
    // Set 2, vector #712: message = 712 zero bits
    [TestCase(712, "4dddc973794411c00149ede24149bf09d80f94d55f015d6c")]
    // Set 2, vector #720: message = 720 zero bits
    [TestCase(720, "0844887c98bf4433562145b4e7daeed412d6b6f924f8f857")]
    // Set 2, vector #728: message = 728 zero bits
    [TestCase(728, "e50860250831373b16af3f034d9d82bf0175fb88224d84c1")]
    // Set 2, vector #736: message = 736 zero bits
    [TestCase(736, "5893af49a5a09d268ef99d5aa5c76ea69d204ae8e8e29344")]
    // Set 2, vector #744: message = 744 zero bits
    [TestCase(744, "5e12d49b53cd6be5b7c2d316c11240368d55adbaf2f35166")]
    // Set 2, vector #752: message = 752 zero bits
    [TestCase(752, "3450614c7b5de94fcf3306dd7bd8a5b9eb8b65119c1736ca")]
    // Set 2, vector #760: message = 760 zero bits
    [TestCase(760, "7028c1e2abad42d552df6bb086559eff79ae6eb6e127690a")]
    // Set 2, vector #768: message = 768 zero bits
    [TestCase(768, "8afa59278b1c5e8dd4fb3e212fc5bbe5a2c2fa05a73316c2")]
    // Set 2, vector #776: message = 776 zero bits
    [TestCase(776, "e3839a68a4703352ed48fa858143139e205573defa9dea59")]
    // Set 2, vector #784: message = 784 zero bits
    [TestCase(784, "ba0ba09e11b0ed91bc02daa80b382cafc6c8a523b24e8e9e")]
    // Set 2, vector #792: message = 792 zero bits
    [TestCase(792, "72137c49d16700eb0d05601a65676dc2f589722c3659f467")]
    // Set 2, vector #800: message = 800 zero bits
    [TestCase(800, "ea9a3e39816a58ee8216ef274c0d5350bee9cbcc279e2d9c")]
    // Set 2, vector #808: message = 808 zero bits
    [TestCase(808, "a00fa3989e684423f0840e6b483ce522210515c324293385")]
    // Set 2, vector #816: message = 816 zero bits
    [TestCase(816, "ea177a2509c47dfe6c38cc30cc09b50922848c289c167ab3")]
    // Set 2, vector #824: message = 824 zero bits
    [TestCase(824, "934a7da3a193b2d9ec73b3a52fc923d335723490696cb92f")]
    // Set 2, vector #832: message = 832 zero bits
    [TestCase(832, "275a1982549d9d0591af26dfc7719290c9e96d32aa982e28")]
    // Set 2, vector #840: message = 840 zero bits
    [TestCase(840, "c361ebb6b7232f3a411c8c3760cc6759d05a36ddcbb2e564")]
    // Set 2, vector #848: message = 848 zero bits
    [TestCase(848, "c7f0016edfdb30bccf19dcd7392d77fa4a5387062c2c8e30")]
    // Set 2, vector #856: message = 856 zero bits
    [TestCase(856, "4dce8997edd60954a92f38847320bf4952944595a1f708ca")]
    // Set 2, vector #864: message = 864 zero bits
    [TestCase(864, "6791472ca5ffc0505a5264132359c36f3340f665e490061f")]
    // Set 2, vector #872: message = 872 zero bits
    [TestCase(872, "db9c74d2147063fe2fd3710bae8d8ffa6b1bf6d1d0681f0f")]
    // Set 2, vector #880: message = 880 zero bits
    [TestCase(880, "110dc24d81fdbd52d9c9ecf4c5efa96109a28ffda729ae10")]
    // Set 2, vector #888: message = 888 zero bits
    [TestCase(888, "acf0195bbd7a1ce2ff3da616f556f690820e68d227fcbbaf")]
    // Set 2, vector #896: message = 896 zero bits
    [TestCase(896, "52467ebf1fce58669b3784c4158476ac3aeaff1bcf015a83")]
    // Set 2, vector #904: message = 904 zero bits
    [TestCase(904, "26beab9e77d8ad648ece31d1eec980298093de13b1f9da74")]
    // Set 2, vector #912: message = 912 zero bits
    [TestCase(912, "5c0e60f874fc3783f1c4aeda0c61904a4bd7ca9bcbb648fe")]
    // Set 2, vector #920: message = 920 zero bits
    [TestCase(920, "b17e13de69d992b0633bbda2d6ab71466053c56f94a7ddf3")]
    // Set 2, vector #928: message = 928 zero bits
    [TestCase(928, "f6bfe234218242caf538ebe5e131acd92cd479ed87cf569b")]
    // Set 2, vector #936: message = 936 zero bits
    [TestCase(936, "4651a5f6c18d7fe33f62a08a197113b284fff02a7e95a8a5")]
    // Set 2, vector #944: message = 944 zero bits
    [TestCase(944, "b70d4d7d88395d6eb0d32869fe3d3a2b7056dcaf4945d532")]
    // Set 2, vector #952: message = 952 zero bits
    [TestCase(952, "4c9c2e16c528d065840d5c24e66ab46a021619d9662157e0")]
    // Set 2, vector #960: message = 960 zero bits
    [TestCase(960, "d95f7ddaf0982072af928168301bb867921ca8561c760592")]
    // Set 2, vector #968: message = 968 zero bits
    [TestCase(968, "4a963033836262b146f04190e059f141d7c17e781d3e26b0")]
    // Set 2, vector #976: message = 976 zero bits
    [TestCase(976, "8dfa1e6611cf5b7e6bf797b06b1b251ee6a9f03a91fb07e5")]
    // Set 2, vector #984: message = 984 zero bits
    [TestCase(984, "0085743d7f3854b87377d48cb10a58c3f878a31e1f3e5e75")]
    // Set 2, vector #992: message = 992 zero bits
    [TestCase(992, "568d4abea3c2d6fcdb3e1c4a967e83c3ac26aee9a552936f")]
    // Set 2, vector #1000: message = 1000 zero bits
    [TestCase(1000, "09d578332a403b63d90b214a08c1afc2847f8ef018add4db")]
    // Set 2, vector #1008: message = 1008 zero bits
    [TestCase(1008, "6a426e9fccfdbad448ab03ba51cee3fafbae3cffb008666b")]
    // Set 2, vector #1016: message = 1016 zero bits
    [TestCase(1016, "cee6dc7c1e10f6f87702070a37895b6f87a9d3eee5261097")]
    [Test]
    public void Set2_NZeroBits(int zeroBits, string expected)
    {
        byte[] input = new byte[zeroBits / 8];

        Assert.That(
            new Tiger2().ComputeHash(input).ToHexString(),
            Is.EqualTo(expected));
    }

    // Set 3, vector #0: message = 512-bit string with a single 1-bit at bit position 0 (0*00,80,63*00)
    [TestCase(0, "c380a44fc98df30033706b205994915e9605b7ebf4ad981e")]
    // Set 3, vector #1: message = 512-bit string with a single 1-bit at bit position 1 (0*00,40,63*00)
    [TestCase(1, "6daf682e0c6f8cd811385c55994515d92d83cf333c230ccb")]
    // Set 3, vector #2: message = 512-bit string with a single 1-bit at bit position 2 (0*00,20,63*00)
    [TestCase(2, "5eac9623b188335114079b31f2e42fa61aa99f4292432ed0")]
    // Set 3, vector #3: message = 512-bit string with a single 1-bit at bit position 3 (0*00,10,63*00)
    [TestCase(3, "da08ef7413890f21a5617aa1f5ac4fa56074e4088a5a03e3")]
    // Set 3, vector #4: message = 512-bit string with a single 1-bit at bit position 4 (0*00,08,63*00)
    [TestCase(4, "359b88ae41e9129aaa8123140a275051a75e4ebf610c1e91")]
    // Set 3, vector #5: message = 512-bit string with a single 1-bit at bit position 5 (0*00,04,63*00)
    [TestCase(5, "6be1a899eaaf9a64343ea090ca4c075383d9cf002afb2a46")]
    // Set 3, vector #6: message = 512-bit string with a single 1-bit at bit position 6 (0*00,02,63*00)
    [TestCase(6, "2bb0a501cced454fcabfbf466fcf2093bd0a8cc2c149fd13")]
    // Set 3, vector #7: message = 512-bit string with a single 1-bit at bit position 7 (0*00,01,63*00)
    [TestCase(7, "4131b3e9b62853e1fc7d8a75db492feeafb41294570c81ba")]
    // Set 3, vector #8: message = 512-bit string with a single 1-bit at bit position 8 (1*00,80,62*00)
    [TestCase(8, "02a8873995a199d8cacf9b44bd91f046b427676695445532")]
    // Set 3, vector #9: message = 512-bit string with a single 1-bit at bit position 9 (1*00,40,62*00)
    [TestCase(9, "9e416238c958f87cb13708d31684a334d82eac2991aff1e5")]
    // Set 3, vector #10: message = 512-bit string with a single 1-bit at bit position 10 (1*00,20,62*00)
    [TestCase(10, "7263aba832c9b21ba476bacf4c1c95bdec6eb181705930bc")]
    // Set 3, vector #11: message = 512-bit string with a single 1-bit at bit position 11 (1*00,10,62*00)
    [TestCase(11, "97a0d194744a49f6e04abf9351fd94e6b734a2c490c561a3")]
    // Set 3, vector #12: message = 512-bit string with a single 1-bit at bit position 12 (1*00,08,62*00)
    [TestCase(12, "839a73e06a3a0fc747703e22101d0b695f1ec1bf726721a4")]
    // Set 3, vector #13: message = 512-bit string with a single 1-bit at bit position 13 (1*00,04,62*00)
    [TestCase(13, "8c814f36b9ded5983e179b241deee39f7defed83f1ebbdc4")]
    // Set 3, vector #14: message = 512-bit string with a single 1-bit at bit position 14 (1*00,02,62*00)
    [TestCase(14, "dcc16de4eabe089c89b07b805ec428f8dfece231764860b7")]
    // Set 3, vector #15: message = 512-bit string with a single 1-bit at bit position 15 (1*00,01,62*00)
    [TestCase(15, "20ba1f647a7887cc02f06d64e834a15262a7042852f312da")]
    // Set 3, vector #16: message = 512-bit string with a single 1-bit at bit position 16 (2*00,80,61*00)
    [TestCase(16, "80ae8a86954ef0a299cf3f7f3400145a0417dac67c92c6fb")]
    // Set 3, vector #17: message = 512-bit string with a single 1-bit at bit position 17 (2*00,40,61*00)
    [TestCase(17, "44e4232b997e7137ac97ff7bb5e58fcbe40ddf4cd222468f")]
    // Set 3, vector #18: message = 512-bit string with a single 1-bit at bit position 18 (2*00,20,61*00)
    [TestCase(18, "90ad4ad7dbeb578803fa8c725f1804d33694d5ea6fa9ae3c")]
    // Set 3, vector #19: message = 512-bit string with a single 1-bit at bit position 19 (2*00,10,61*00)
    [TestCase(19, "1a5654b84eff7058a47982c4fda9fb598b3e44e3d971a94f")]
    // Set 3, vector #20: message = 512-bit string with a single 1-bit at bit position 20 (2*00,08,61*00)
    [TestCase(20, "c85bd3189602ce476f22c441f350bebb08e57a9226c6b51a")]
    // Set 3, vector #21: message = 512-bit string with a single 1-bit at bit position 21 (2*00,04,61*00)
    [TestCase(21, "58d4109ff56c9c10004bae84ee2be80acadb67175df660f1")]
    // Set 3, vector #22: message = 512-bit string with a single 1-bit at bit position 22 (2*00,02,61*00)
    [TestCase(22, "79390183c3d1d7b6ec927a8759112e575f7b43b187c9a93f")]
    // Set 3, vector #23: message = 512-bit string with a single 1-bit at bit position 23 (2*00,01,61*00)
    [TestCase(23, "e911c0e03d25219eabc9fe47a929022d69e925fb30d2e356")]
    // Set 3, vector #24: message = 512-bit string with a single 1-bit at bit position 24 (3*00,80,60*00)
    [TestCase(24, "8cdedc61148d1c2e0dd5d20316d6ab38d93079efa7516af8")]
    // Set 3, vector #25: message = 512-bit string with a single 1-bit at bit position 25 (3*00,40,60*00)
    [TestCase(25, "de165157c167d0d3158d52f244322fcdc7747887f22915b7")]
    // Set 3, vector #26: message = 512-bit string with a single 1-bit at bit position 26 (3*00,20,60*00)
    [TestCase(26, "7e96e1662eff0ad61014eda3732af77675450f237ed2af0b")]
    // Set 3, vector #27: message = 512-bit string with a single 1-bit at bit position 27 (3*00,10,60*00)
    [TestCase(27, "cffa4e6769f67745fa64a2f51b74f1c035dfe466a8b14a95")]
    // Set 3, vector #28: message = 512-bit string with a single 1-bit at bit position 28 (3*00,08,60*00)
    [TestCase(28, "25100b5e8a19165d90fd21c3e0f9916475b836ee0b02f1a2")]
    // Set 3, vector #29: message = 512-bit string with a single 1-bit at bit position 29 (3*00,04,60*00)
    [TestCase(29, "cf13c84c7a3f2d4899f99e4b2b75a1aa54afe91c8c3f549b")]
    // Set 3, vector #30: message = 512-bit string with a single 1-bit at bit position 30 (3*00,02,60*00)
    [TestCase(30, "63685322b6131b47f86313edfdd5dfca37af4efc7a3f1368")]
    // Set 3, vector #31: message = 512-bit string with a single 1-bit at bit position 31 (3*00,01,60*00)
    [TestCase(31, "d5dcbc0a2d9e7d64bb7793f3b7268f39d3d62a209cba9b0d")]
    // Set 3, vector #32: message = 512-bit string with a single 1-bit at bit position 32 (4*00,80,59*00)
    [TestCase(32, "bb2161c68a3a241d23efc8864e0a37b1549c2a78d2836031")]
    // Set 3, vector #33: message = 512-bit string with a single 1-bit at bit position 33 (4*00,40,59*00)
    [TestCase(33, "315ca9d1696a7a2117dfbb7e9b5fd2abdcfd25668962d72a")]
    // Set 3, vector #34: message = 512-bit string with a single 1-bit at bit position 34 (4*00,20,59*00)
    [TestCase(34, "b01a2b0fcd1fda89034c85bb155a0ef21ad698a26723d795")]
    // Set 3, vector #35: message = 512-bit string with a single 1-bit at bit position 35 (4*00,10,59*00)
    [TestCase(35, "243fdd0fd11057ac7f03f33077f5dd8958eb46e5c579c66a")]
    // Set 3, vector #36: message = 512-bit string with a single 1-bit at bit position 36 (4*00,08,59*00)
    [TestCase(36, "78b0871ffc0a492658bb51c6ab500d8522d74ceb1c050dfe")]
    // Set 3, vector #37: message = 512-bit string with a single 1-bit at bit position 37 (4*00,04,59*00)
    [TestCase(37, "88ccbb5572e258bf0d7c9ff62cdf3aae1530960c96b0026e")]
    // Set 3, vector #38: message = 512-bit string with a single 1-bit at bit position 38 (4*00,02,59*00)
    [TestCase(38, "7876126649540bd6e46165db4f0515338589e7143f5fd8d8")]
    // Set 3, vector #39: message = 512-bit string with a single 1-bit at bit position 39 (4*00,01,59*00)
    [TestCase(39, "62b5f33a355ac15fa89d90718206c8d49ef5214c4a2ad466")]
    // Set 3, vector #40: message = 512-bit string with a single 1-bit at bit position 40 (5*00,80,58*00)
    [TestCase(40, "b5e6abfeb6f33fb8bc5f265f5b8302633e7d96d0361c3a58")]
    // Set 3, vector #41: message = 512-bit string with a single 1-bit at bit position 41 (5*00,40,58*00)
    [TestCase(41, "3d792597f8a4bd6c85a94c1c66be8d498e1f20370f6c6f24")]
    // Set 3, vector #42: message = 512-bit string with a single 1-bit at bit position 42 (5*00,20,58*00)
    [TestCase(42, "fe95abf59ff1ed8ddb0eeacf030f2cb6cb42189218f67d50")]
    // Set 3, vector #43: message = 512-bit string with a single 1-bit at bit position 43 (5*00,10,58*00)
    [TestCase(43, "9d1442740470c3f518711fafef7008a5b03cede3809e7c87")]
    // Set 3, vector #44: message = 512-bit string with a single 1-bit at bit position 44 (5*00,08,58*00)
    [TestCase(44, "90ef07d70af19df6751fcff10d32456211cc623c8428ee69")]
    // Set 3, vector #45: message = 512-bit string with a single 1-bit at bit position 45 (5*00,04,58*00)
    [TestCase(45, "c357af878389e3e0597bbb553c64b23da8d0707f249ad2dc")]
    // Set 3, vector #46: message = 512-bit string with a single 1-bit at bit position 46 (5*00,02,58*00)
    [TestCase(46, "c237ecf550b2e312daba9c448c1a3d452aefd027b3e9f5b0")]
    // Set 3, vector #47: message = 512-bit string with a single 1-bit at bit position 47 (5*00,01,58*00)
    [TestCase(47, "28463cc20613656facc68eaebbdeeef46553358bb1fc27a9")]
    // Set 3, vector #48: message = 512-bit string with a single 1-bit at bit position 48 (6*00,80,57*00)
    [TestCase(48, "431c759cf733fcf3964e1f5ed2f3aa313821a1e8ea8cc2cf")]
    // Set 3, vector #49: message = 512-bit string with a single 1-bit at bit position 49 (6*00,40,57*00)
    [TestCase(49, "ac5953c1abbbf0603849305af61cd6aa677c0222bca91b84")]
    // Set 3, vector #50: message = 512-bit string with a single 1-bit at bit position 50 (6*00,20,57*00)
    [TestCase(50, "30001c9069cf971c84b89e6e43489baa77292c46a7f13989")]
    // Set 3, vector #51: message = 512-bit string with a single 1-bit at bit position 51 (6*00,10,57*00)
    [TestCase(51, "aee5d23c8329b662a3c81802d982e78e59a959a436f6e7bb")]
    // Set 3, vector #52: message = 512-bit string with a single 1-bit at bit position 52 (6*00,08,57*00)
    [TestCase(52, "cf89b6acfa8808a54b683c1b44d757e4d4ac527f50d3b612")]
    // Set 3, vector #53: message = 512-bit string with a single 1-bit at bit position 53 (6*00,04,57*00)
    [TestCase(53, "419350c3fcfde508ce57964c3ff62dfb15baab89511c40ef")]
    // Set 3, vector #54: message = 512-bit string with a single 1-bit at bit position 54 (6*00,02,57*00)
    [TestCase(54, "94670c89b96deb96d14d6d1b26a325716594ab46fa574de7")]
    // Set 3, vector #55: message = 512-bit string with a single 1-bit at bit position 55 (6*00,01,57*00)
    [TestCase(55, "cda37f4e9b64e7a2410484d0da5297c22fcaac2c5720106b")]
    // Set 3, vector #56: message = 512-bit string with a single 1-bit at bit position 56 (7*00,80,56*00)
    [TestCase(56, "2cba5727513040bd7efe765bfd0951ff85f927798fcd834a")]
    // Set 3, vector #57: message = 512-bit string with a single 1-bit at bit position 57 (7*00,40,56*00)
    [TestCase(57, "96f139a3be593eb0e9d935915dd46abe8889638d207b9314")]
    // Set 3, vector #58: message = 512-bit string with a single 1-bit at bit position 58 (7*00,20,56*00)
    [TestCase(58, "4cc17346c5d26a729caba436e902bbb727e70d13b6781db6")]
    // Set 3, vector #59: message = 512-bit string with a single 1-bit at bit position 59 (7*00,10,56*00)
    [TestCase(59, "945300e27729d6600eaf4bfee582ef63f088daf8acd798ca")]
    // Set 3, vector #60: message = 512-bit string with a single 1-bit at bit position 60 (7*00,08,56*00)
    [TestCase(60, "44bc363c91df843a3e22aecd3f84699e71e1e087a4782ab3")]
    // Set 3, vector #61: message = 512-bit string with a single 1-bit at bit position 61 (7*00,04,56*00)
    [TestCase(61, "2dc73bf710a09d80496a007147e4656d5820c5c87a52a799")]
    // Set 3, vector #62: message = 512-bit string with a single 1-bit at bit position 62 (7*00,02,56*00)
    [TestCase(62, "06cc489a4603a66f72e2905080435a359dae2e3e1a4a8b66")]
    // Set 3, vector #63: message = 512-bit string with a single 1-bit at bit position 63 (7*00,01,56*00)
    [TestCase(63, "492b9f375b0bdc56930098a3249da440cd88f32d4b764164")]
    // Set 3, vector #64: message = 512-bit string with a single 1-bit at bit position 64 (8*00,80,55*00)
    [TestCase(64, "86fe60bd3793605d5433f98a40f007330f621bc2a43f9d68")]
    // Set 3, vector #65: message = 512-bit string with a single 1-bit at bit position 65 (8*00,40,55*00)
    [TestCase(65, "b7e7ce62686741453c031b2911c4b6e680d08b254922f439")]
    // Set 3, vector #66: message = 512-bit string with a single 1-bit at bit position 66 (8*00,20,55*00)
    [TestCase(66, "8693e5c08cce33191ce512ef2e74c7b5859c05f03580c8d0")]
    // Set 3, vector #67: message = 512-bit string with a single 1-bit at bit position 67 (8*00,10,55*00)
    [TestCase(67, "d261bd8853b89c2f8b66ca2a0f9dafba6c6a0bc39ba78398")]
    // Set 3, vector #68: message = 512-bit string with a single 1-bit at bit position 68 (8*00,08,55*00)
    [TestCase(68, "20b6940deb4d67f15fae5dddb404672059d20a792f7a2566")]
    // Set 3, vector #69: message = 512-bit string with a single 1-bit at bit position 69 (8*00,04,55*00)
    [TestCase(69, "3d6934cccdbfb70edef30045f72e2c0ca979b4c09188dbf9")]
    // Set 3, vector #70: message = 512-bit string with a single 1-bit at bit position 70 (8*00,02,55*00)
    [TestCase(70, "86a2bbebdfff7e8f01ae22dc011fbd6d6389ea11a80d1537")]
    // Set 3, vector #71: message = 512-bit string with a single 1-bit at bit position 71 (8*00,01,55*00)
    [TestCase(71, "c14e2386a6249cfb34c1ce8d7d7153829ae0c045202ac0d0")]
    // Set 3, vector #72: message = 512-bit string with a single 1-bit at bit position 72 (9*00,80,54*00)
    [TestCase(72, "7e16f92b55bbbddd78cf540ee68f422495908b471513ca52")]
    // Set 3, vector #73: message = 512-bit string with a single 1-bit at bit position 73 (9*00,40,54*00)
    [TestCase(73, "b31560161c6bceeafd7c434d26adc1380f542c5ce23a7f33")]
    // Set 3, vector #74: message = 512-bit string with a single 1-bit at bit position 74 (9*00,20,54*00)
    [TestCase(74, "3e42966752685d42d0d58b62aa8e9287139e0494cf2defbf")]
    // Set 3, vector #75: message = 512-bit string with a single 1-bit at bit position 75 (9*00,10,54*00)
    [TestCase(75, "496afe2b4ddd78e46f5392cd417ca452ae9d63af76d65f5a")]
    // Set 3, vector #76: message = 512-bit string with a single 1-bit at bit position 76 (9*00,08,54*00)
    [TestCase(76, "856656e89d79a12dc7e4e241995346156c4ef4cbe879f671")]
    // Set 3, vector #77: message = 512-bit string with a single 1-bit at bit position 77 (9*00,04,54*00)
    [TestCase(77, "d50b717e963fa39ac6d9c0ee59a401ea2054a62d269839d9")]
    // Set 3, vector #78: message = 512-bit string with a single 1-bit at bit position 78 (9*00,02,54*00)
    [TestCase(78, "ce4f0f50bab7f475a83a9e5b3f5ae253eeba779433f93d0b")]
    // Set 3, vector #79: message = 512-bit string with a single 1-bit at bit position 79 (9*00,01,54*00)
    [TestCase(79, "82ddc7d82f9d9ccaebcaddea245b41f6e426c85b03bd8771")]
    // Set 3, vector #80: message = 512-bit string with a single 1-bit at bit position 80 (10*00,80,53*00)
    [TestCase(80, "6b12a7f8162df67023a4c7e8ff61ef42b7634a15d19f9bfc")]
    // Set 3, vector #81: message = 512-bit string with a single 1-bit at bit position 81 (10*00,40,53*00)
    [TestCase(81, "28b24fd92c73b48216d10ceadb0484bc239a9644fd83dff8")]
    // Set 3, vector #82: message = 512-bit string with a single 1-bit at bit position 82 (10*00,20,53*00)
    [TestCase(82, "c6fe075b4dce972d174d8f725aa0d3286ff9300794c41049")]
    // Set 3, vector #83: message = 512-bit string with a single 1-bit at bit position 83 (10*00,10,53*00)
    [TestCase(83, "8582851e40b03aebf3a28d0c3e7db684d9144e17754c5a18")]
    // Set 3, vector #84: message = 512-bit string with a single 1-bit at bit position 84 (10*00,08,53*00)
    [TestCase(84, "804a83910dafd13552be4d1fe2db551e4f87791e40500b96")]
    // Set 3, vector #85: message = 512-bit string with a single 1-bit at bit position 85 (10*00,04,53*00)
    [TestCase(85, "f98bafadf2ec4711bacff0c3bb849c4da835b12400765ec3")]
    // Set 3, vector #86: message = 512-bit string with a single 1-bit at bit position 86 (10*00,02,53*00)
    [TestCase(86, "2a6b55763ff9f8f9ca129a6dbf75a9e66d2b814d2e6b41ef")]
    // Set 3, vector #87: message = 512-bit string with a single 1-bit at bit position 87 (10*00,01,53*00)
    [TestCase(87, "2e243ffb6ebda647d1fdd917bcffe24b6f93920ee1346f2a")]
    // Set 3, vector #88: message = 512-bit string with a single 1-bit at bit position 88 (11*00,80,52*00)
    [TestCase(88, "a312fa39dfd63a97d7202fed841b8d6f96269fbcd3ff9802")]
    // Set 3, vector #89: message = 512-bit string with a single 1-bit at bit position 89 (11*00,40,52*00)
    [TestCase(89, "df81d94e8168a58ebc2b4fd14ca662f3753531958509bab3")]
    // Set 3, vector #90: message = 512-bit string with a single 1-bit at bit position 90 (11*00,20,52*00)
    [TestCase(90, "0be96a3f41860c35f16c4f8e0fe41b135850472f33fdfbe2")]
    // Set 3, vector #91: message = 512-bit string with a single 1-bit at bit position 91 (11*00,10,52*00)
    [TestCase(91, "e0dbfc489ce8aa55ad3ddd11c07fe6dd72da629d2e5bb8c5")]
    // Set 3, vector #92: message = 512-bit string with a single 1-bit at bit position 92 (11*00,08,52*00)
    [TestCase(92, "36b26d2f4dbd3fce308f01843bcd637ca2a7702468381a30")]
    // Set 3, vector #93: message = 512-bit string with a single 1-bit at bit position 93 (11*00,04,52*00)
    [TestCase(93, "bcd30b5ae7bbdbb6aabb33194fafbb415d7d8338b1dc33a3")]
    // Set 3, vector #94: message = 512-bit string with a single 1-bit at bit position 94 (11*00,02,52*00)
    [TestCase(94, "4b97b4bbb0b03fdeebe860abcfe2a9889d1e52a4267a8932")]
    // Set 3, vector #95: message = 512-bit string with a single 1-bit at bit position 95 (11*00,01,52*00)
    [TestCase(95, "989f8d9ae297f830f517fe44b52a7d1bda4c657092526522")]
    // Set 3, vector #96: message = 512-bit string with a single 1-bit at bit position 96 (12*00,80,51*00)
    [TestCase(96, "c5d2106818db6a49329c8ee743fbae2c440b9d0812860aa0")]
    // Set 3, vector #97: message = 512-bit string with a single 1-bit at bit position 97 (12*00,40,51*00)
    [TestCase(97, "19ebe76641dfa2a02b5f61eb71b7ee53f1f142e35f778f19")]
    // Set 3, vector #98: message = 512-bit string with a single 1-bit at bit position 98 (12*00,20,51*00)
    [TestCase(98, "d171f033be90dcbedeaad999a73b131b3f6be0fa5443c925")]
    // Set 3, vector #99: message = 512-bit string with a single 1-bit at bit position 99 (12*00,10,51*00)
    [TestCase(99, "28a2c8ddaf8cde6a9879d1581ad51d287141cc2f37ad3fac")]
    // Set 3, vector #100: message = 512-bit string with a single 1-bit at bit position 100 (12*00,08,51*00)
    [TestCase(100, "e9efb3edf6f48bf905b2e4bd01f58d46ca79903d8465fa1b")]
    // Set 3, vector #101: message = 512-bit string with a single 1-bit at bit position 101 (12*00,04,51*00)
    [TestCase(101, "4dc326de95d445ff95ed69fddf530ed2c5a6bee172ce0339")]
    // Set 3, vector #102: message = 512-bit string with a single 1-bit at bit position 102 (12*00,02,51*00)
    [TestCase(102, "cc99985db8b98cc137f888aea95b325e9e8e0c83222dfc8a")]
    // Set 3, vector #103: message = 512-bit string with a single 1-bit at bit position 103 (12*00,01,51*00)
    [TestCase(103, "04a407f4d17e5a5c846dd83d250ac9beff60dc64a56cfdca")]
    // Set 3, vector #104: message = 512-bit string with a single 1-bit at bit position 104 (13*00,80,50*00)
    [TestCase(104, "7cfb2cf02ec9733562500aa1a02c8523f0a858aa4999cfd4")]
    // Set 3, vector #105: message = 512-bit string with a single 1-bit at bit position 105 (13*00,40,50*00)
    [TestCase(105, "77e6ec62f20cf5c39898f7a3db6d80693a0fa701cf0900f0")]
    // Set 3, vector #106: message = 512-bit string with a single 1-bit at bit position 106 (13*00,20,50*00)
    [TestCase(106, "865dd9d1b81414082dc178bf17fe76772d9e721cc6be564b")]
    // Set 3, vector #107: message = 512-bit string with a single 1-bit at bit position 107 (13*00,10,50*00)
    [TestCase(107, "589c891f4c37e5da4c500fff6291c89dc23d1180426ab887")]
    // Set 3, vector #108: message = 512-bit string with a single 1-bit at bit position 108 (13*00,08,50*00)
    [TestCase(108, "8dbf58cf70818194abef315507c8e9fe37e4247580311040")]
    // Set 3, vector #109: message = 512-bit string with a single 1-bit at bit position 109 (13*00,04,50*00)
    [TestCase(109, "a517db95d211cda1269c85f97fd73c6653ae62599ee90ec7")]
    // Set 3, vector #110: message = 512-bit string with a single 1-bit at bit position 110 (13*00,02,50*00)
    [TestCase(110, "87d6200832c67fab81d1025224bd420cbf2a918c051271e8")]
    // Set 3, vector #111: message = 512-bit string with a single 1-bit at bit position 111 (13*00,01,50*00)
    [TestCase(111, "c6bfcf0378b1944947ad7281c540bb43895b16053670d9ea")]
    // Set 3, vector #112: message = 512-bit string with a single 1-bit at bit position 112 (14*00,80,49*00)
    [TestCase(112, "1790d006cafb63a8f31e7fdc144a04c1641c241cf5d43554")]
    // Set 3, vector #113: message = 512-bit string with a single 1-bit at bit position 113 (14*00,40,49*00)
    [TestCase(113, "eb0734b20b5acdc9697920ac01501e289302a0488405d7ed")]
    // Set 3, vector #114: message = 512-bit string with a single 1-bit at bit position 114 (14*00,20,49*00)
    [TestCase(114, "cfc48521089090c4bf3aaed1215a1795bd72b3b5676948b5")]
    // Set 3, vector #115: message = 512-bit string with a single 1-bit at bit position 115 (14*00,10,49*00)
    [TestCase(115, "0073e90eb2ab27cc8c4167f6678a8544cd112521c20867dc")]
    // Set 3, vector #116: message = 512-bit string with a single 1-bit at bit position 116 (14*00,08,49*00)
    [TestCase(116, "f2959d70d63c6561b2357e506d8750cbe9d9f36c876aba8b")]
    // Set 3, vector #117: message = 512-bit string with a single 1-bit at bit position 117 (14*00,04,49*00)
    [TestCase(117, "bc2e7dfed455cfb31aa311ff753182e46721b4dd6f208d2b")]
    // Set 3, vector #118: message = 512-bit string with a single 1-bit at bit position 118 (14*00,02,49*00)
    [TestCase(118, "c06c4f1bfdf25cabd65aa080723140c5ca518741df613189")]
    // Set 3, vector #119: message = 512-bit string with a single 1-bit at bit position 119 (14*00,01,49*00)
    [TestCase(119, "cd3b9232decc861def715c1938f6e8cbd985b7a7550cd710")]
    // Set 3, vector #120: message = 512-bit string with a single 1-bit at bit position 120 (15*00,80,48*00)
    [TestCase(120, "85e2313133c60aa907ed2e0458528003fc7fc28f3a490750")]
    // Set 3, vector #121: message = 512-bit string with a single 1-bit at bit position 121 (15*00,40,48*00)
    [TestCase(121, "a064ffaf65806cb4f3ef36fb8779bd02ac5461299f638a42")]
    // Set 3, vector #122: message = 512-bit string with a single 1-bit at bit position 122 (15*00,20,48*00)
    [TestCase(122, "e4d34425fd0c150b608e5f7065df36ecc5c86d88d72894bf")]
    // Set 3, vector #123: message = 512-bit string with a single 1-bit at bit position 123 (15*00,10,48*00)
    [TestCase(123, "d31f276ec5108358e04ba0ea030f302cfe569cb22baa61cd")]
    // Set 3, vector #124: message = 512-bit string with a single 1-bit at bit position 124 (15*00,08,48*00)
    [TestCase(124, "02959f498fdc3459ec9e16a0da05abe25cbe297fd5bc5381")]
    // Set 3, vector #125: message = 512-bit string with a single 1-bit at bit position 125 (15*00,04,48*00)
    [TestCase(125, "0facce20d81f07f79287b2e4e460eafeac7100c0eeb5cbe2")]
    // Set 3, vector #126: message = 512-bit string with a single 1-bit at bit position 126 (15*00,02,48*00)
    [TestCase(126, "136a710b48ff2a7bd5f54be705b1812f8ef3f66c1eb6b5fc")]
    // Set 3, vector #127: message = 512-bit string with a single 1-bit at bit position 127 (15*00,01,48*00)
    [TestCase(127, "69818c16425833f9149cf73c3c635630ac83869a6302bd15")]
    // Set 3, vector #128: message = 512-bit string with a single 1-bit at bit position 128 (16*00,80,47*00)
    [TestCase(128, "0ff2cd959c821e102ee1b471c7550448bd5590de0ff30f97")]
    // Set 3, vector #129: message = 512-bit string with a single 1-bit at bit position 129 (16*00,40,47*00)
    [TestCase(129, "0487ca1e646ff87f725b05158eaf97082e83ab1503b97d6f")]
    // Set 3, vector #130: message = 512-bit string with a single 1-bit at bit position 130 (16*00,20,47*00)
    [TestCase(130, "c711e5faed7a077a920580d86bb18dda809d913f71a9ae7c")]
    // Set 3, vector #131: message = 512-bit string with a single 1-bit at bit position 131 (16*00,10,47*00)
    [TestCase(131, "c5415a19b6383c6ff12f3264f3b98d305bab15e4eb7221b3")]
    // Set 3, vector #132: message = 512-bit string with a single 1-bit at bit position 132 (16*00,08,47*00)
    [TestCase(132, "78cc7f1dc62d4a9861d8860aa15a69dc3533073dae07117d")]
    // Set 3, vector #133: message = 512-bit string with a single 1-bit at bit position 133 (16*00,04,47*00)
    [TestCase(133, "f6961a51b11dd3a7430a5fe37e0cc3690f210df6c0644305")]
    // Set 3, vector #134: message = 512-bit string with a single 1-bit at bit position 134 (16*00,02,47*00)
    [TestCase(134, "cc183ef1c7945578521682ab94a0ebe74c374abcd83ee1f1")]
    // Set 3, vector #135: message = 512-bit string with a single 1-bit at bit position 135 (16*00,01,47*00)
    [TestCase(135, "5dd6aad8d07aca491339114422311eeb2dbdaf3fc356434f")]
    // Set 3, vector #136: message = 512-bit string with a single 1-bit at bit position 136 (17*00,80,46*00)
    [TestCase(136, "3180baca96de5af8d32445e0b210fcc505474821a62f9a04")]
    // Set 3, vector #137: message = 512-bit string with a single 1-bit at bit position 137 (17*00,40,46*00)
    [TestCase(137, "502c605e12d80c216f9b77b5d5e47b4c69967e7980cb4b1d")]
    // Set 3, vector #138: message = 512-bit string with a single 1-bit at bit position 138 (17*00,20,46*00)
    [TestCase(138, "e474cccd58631ea47f04e3b8d2924b4ff64a08bb851b5ffb")]
    // Set 3, vector #139: message = 512-bit string with a single 1-bit at bit position 139 (17*00,10,46*00)
    [TestCase(139, "608cfe91ee9078918bd83198b0f1a81d07433d35e21b6bcd")]
    // Set 3, vector #140: message = 512-bit string with a single 1-bit at bit position 140 (17*00,08,46*00)
    [TestCase(140, "e31e62442a53784dc6c14136dec031678a395b8051007169")]
    // Set 3, vector #141: message = 512-bit string with a single 1-bit at bit position 141 (17*00,04,46*00)
    [TestCase(141, "8fe1c5b713cea441afcbd6aa5debdd9627cf6b40b7254659")]
    // Set 3, vector #142: message = 512-bit string with a single 1-bit at bit position 142 (17*00,02,46*00)
    [TestCase(142, "435841a95d2ebf7a81b89c9eed57e4ad57625b08eb834d25")]
    // Set 3, vector #143: message = 512-bit string with a single 1-bit at bit position 143 (17*00,01,46*00)
    [TestCase(143, "8c03c9764ed1bb71a8666dbd964bc6bc1f35faaf3a9797f2")]
    // Set 3, vector #144: message = 512-bit string with a single 1-bit at bit position 144 (18*00,80,45*00)
    [TestCase(144, "f95aa15e95709a46e74a84b74dd182a0f312c0e94c54bc2e")]
    // Set 3, vector #145: message = 512-bit string with a single 1-bit at bit position 145 (18*00,40,45*00)
    [TestCase(145, "76aa6c980d7e8a9b7c11cf704ffe8ce9c0f99e3d2e9ac586")]
    // Set 3, vector #146: message = 512-bit string with a single 1-bit at bit position 146 (18*00,20,45*00)
    [TestCase(146, "b9794cba18b503fc008508c92da9fee72d8975a4ab6797ae")]
    // Set 3, vector #147: message = 512-bit string with a single 1-bit at bit position 147 (18*00,10,45*00)
    [TestCase(147, "0013542e0ba813a83df06a9b7450900ad6565f39f926aabf")]
    // Set 3, vector #148: message = 512-bit string with a single 1-bit at bit position 148 (18*00,08,45*00)
    [TestCase(148, "5dd624f23a25c23a6756e8932de53be7c2a494a5bc587c8d")]
    // Set 3, vector #149: message = 512-bit string with a single 1-bit at bit position 149 (18*00,04,45*00)
    [TestCase(149, "af42722169fb924c58d0f421850ecf118acc122f570b5bc7")]
    // Set 3, vector #150: message = 512-bit string with a single 1-bit at bit position 150 (18*00,02,45*00)
    [TestCase(150, "dfc2636235cc121402ea3530224273ed8eb431f2ce4aa45f")]
    // Set 3, vector #151: message = 512-bit string with a single 1-bit at bit position 151 (18*00,01,45*00)
    [TestCase(151, "7ed95e018955ee7b6fc4e912ce43e2c1c3a6b2cf2ea553cc")]
    // Set 3, vector #152: message = 512-bit string with a single 1-bit at bit position 152 (19*00,80,44*00)
    [TestCase(152, "3a98c7d4f74cadb37330503698f38110284610bd27073785")]
    // Set 3, vector #153: message = 512-bit string with a single 1-bit at bit position 153 (19*00,40,44*00)
    [TestCase(153, "0a95e914ce07cc6784325627f5bcc05ee00ddcea5665d7ec")]
    // Set 3, vector #154: message = 512-bit string with a single 1-bit at bit position 154 (19*00,20,44*00)
    [TestCase(154, "c0001a053edbc6fdc46dfa3e222e6787070cb632ef482990")]
    // Set 3, vector #155: message = 512-bit string with a single 1-bit at bit position 155 (19*00,10,44*00)
    [TestCase(155, "5811e004c8855d1b6537d977c7f396c1b4ea06114121b340")]
    // Set 3, vector #156: message = 512-bit string with a single 1-bit at bit position 156 (19*00,08,44*00)
    [TestCase(156, "92db976f725dd45dce1f8aab20bc55a984ab6ef4f2fe4784")]
    // Set 3, vector #157: message = 512-bit string with a single 1-bit at bit position 157 (19*00,04,44*00)
    [TestCase(157, "a0567f7bb633cb42204db752a55a34201d88a310443cd8ce")]
    // Set 3, vector #158: message = 512-bit string with a single 1-bit at bit position 158 (19*00,02,44*00)
    [TestCase(158, "332fd2bdbbe1af01706e659c9e47c74903a3823196136616")]
    // Set 3, vector #159: message = 512-bit string with a single 1-bit at bit position 159 (19*00,01,44*00)
    [TestCase(159, "6f13060c4319b189349004c5f5e471a3ac56c869a5d55c7b")]
    // Set 3, vector #160: message = 512-bit string with a single 1-bit at bit position 160 (20*00,80,43*00)
    [TestCase(160, "5aa0b1cec5bbc79a753a6688292411b83a142a92561cc5cf")]
    // Set 3, vector #161: message = 512-bit string with a single 1-bit at bit position 161 (20*00,40,43*00)
    [TestCase(161, "4b9b8371c5775369f0f8dcc1e32370c49a37ceaa9e0f8bab")]
    // Set 3, vector #162: message = 512-bit string with a single 1-bit at bit position 162 (20*00,20,43*00)
    [TestCase(162, "e27c8e14adf33c01041b4bc408e42f55e20ffe649e779c3c")]
    // Set 3, vector #163: message = 512-bit string with a single 1-bit at bit position 163 (20*00,10,43*00)
    [TestCase(163, "4823dd09861d51686106e127957ab8ef6cc35577f330a259")]
    // Set 3, vector #164: message = 512-bit string with a single 1-bit at bit position 164 (20*00,08,43*00)
    [TestCase(164, "a73cd8718aff3e365c92fdf4386694cdfb926a2ca8ec7f2b")]
    // Set 3, vector #165: message = 512-bit string with a single 1-bit at bit position 165 (20*00,04,43*00)
    [TestCase(165, "3d38036ec5b1483f0799df9091ed7a566fde2283c0717630")]
    // Set 3, vector #166: message = 512-bit string with a single 1-bit at bit position 166 (20*00,02,43*00)
    [TestCase(166, "6f394db12b792c6d5d45b6a1295dad3fd37c1b0c0986c785")]
    // Set 3, vector #167: message = 512-bit string with a single 1-bit at bit position 167 (20*00,01,43*00)
    [TestCase(167, "b6714f1efe5670b81e6cf2ac9cac29b52fc62e2fdd8e99a3")]
    // Set 3, vector #168: message = 512-bit string with a single 1-bit at bit position 168 (21*00,80,42*00)
    [TestCase(168, "5a0072fd8da3a3f2ba40d394c95525f137922946f67af4de")]
    // Set 3, vector #169: message = 512-bit string with a single 1-bit at bit position 169 (21*00,40,42*00)
    [TestCase(169, "afc3be1417c7296b2097ba67ed0323714ac2cfb41be089f3")]
    // Set 3, vector #170: message = 512-bit string with a single 1-bit at bit position 170 (21*00,20,42*00)
    [TestCase(170, "d315963cc7bb5d39e1970b7bd04e004232dd905432e365b5")]
    // Set 3, vector #171: message = 512-bit string with a single 1-bit at bit position 171 (21*00,10,42*00)
    [TestCase(171, "c44bc37d6dad7258e99783a60f13f07652811218aa311f46")]
    // Set 3, vector #172: message = 512-bit string with a single 1-bit at bit position 172 (21*00,08,42*00)
    [TestCase(172, "ba91aac981099aaffd9ecd7345b6c4fcea7655e59ca1ff52")]
    // Set 3, vector #173: message = 512-bit string with a single 1-bit at bit position 173 (21*00,04,42*00)
    [TestCase(173, "5bb3c99aeaa28728a0b158765032b6a5a15636d485a214d8")]
    // Set 3, vector #174: message = 512-bit string with a single 1-bit at bit position 174 (21*00,02,42*00)
    [TestCase(174, "3fcf53dcf06a3d4f2c2b623a3c8ddc3970247f6d3da674c4")]
    // Set 3, vector #175: message = 512-bit string with a single 1-bit at bit position 175 (21*00,01,42*00)
    [TestCase(175, "ced1e4912dfe560edddb3f4ed6685f7ebb7f80da7a2697c1")]
    // Set 3, vector #176: message = 512-bit string with a single 1-bit at bit position 176 (22*00,80,41*00)
    [TestCase(176, "a49263ac94ffbf1c354e60f2836174b264c3566e2110d993")]
    // Set 3, vector #177: message = 512-bit string with a single 1-bit at bit position 177 (22*00,40,41*00)
    [TestCase(177, "bb12f10a4dd0eff484fcbfad5d5f47c1cfd1ee6a53aa5580")]
    // Set 3, vector #178: message = 512-bit string with a single 1-bit at bit position 178 (22*00,20,41*00)
    [TestCase(178, "767b546e9d4d3ef5dd28a0b9d0d3797c011387b31523555d")]
    // Set 3, vector #179: message = 512-bit string with a single 1-bit at bit position 179 (22*00,10,41*00)
    [TestCase(179, "afc3956a77b24424db59a9e12a9940585168aad422b4f9b7")]
    // Set 3, vector #180: message = 512-bit string with a single 1-bit at bit position 180 (22*00,08,41*00)
    [TestCase(180, "77d520a0a7e979fcc0b10d456cc418f5a476fc5ce9511316")]
    // Set 3, vector #181: message = 512-bit string with a single 1-bit at bit position 181 (22*00,04,41*00)
    [TestCase(181, "5a7873522d4b60ba14cd761590ef76640adf5320f97f1f80")]
    // Set 3, vector #182: message = 512-bit string with a single 1-bit at bit position 182 (22*00,02,41*00)
    [TestCase(182, "851825e515d24985d553320e1afd4c40959ed376d2c5fd65")]
    // Set 3, vector #183: message = 512-bit string with a single 1-bit at bit position 183 (22*00,01,41*00)
    [TestCase(183, "2f54ab0464836182697fe909ceed14e1e73a07efdb74cca9")]
    // Set 3, vector #184: message = 512-bit string with a single 1-bit at bit position 184 (23*00,80,40*00)
    [TestCase(184, "7feb956b3bfe3a9867676b0f8af2acf7aed19c3d1d68d6bf")]
    // Set 3, vector #185: message = 512-bit string with a single 1-bit at bit position 185 (23*00,40,40*00)
    [TestCase(185, "db004072ce7b1d52e9801bb342847aeb5f9be8ce36b5af55")]
    // Set 3, vector #186: message = 512-bit string with a single 1-bit at bit position 186 (23*00,20,40*00)
    [TestCase(186, "2761aaafc471e83b037161a95766df80c7df46d98a0aac1e")]
    // Set 3, vector #187: message = 512-bit string with a single 1-bit at bit position 187 (23*00,10,40*00)
    [TestCase(187, "cdc26e17d3a3f04ce5b77618d4b83ab4c20ea0b203365d2b")]
    // Set 3, vector #188: message = 512-bit string with a single 1-bit at bit position 188 (23*00,08,40*00)
    [TestCase(188, "29d1847dec4ce7344aaa5af6a75969c286d84a7cdf498cd0")]
    // Set 3, vector #189: message = 512-bit string with a single 1-bit at bit position 189 (23*00,04,40*00)
    [TestCase(189, "f891fe788c50d81638433e07eb334db18e8a0867f3fdc025")]
    // Set 3, vector #190: message = 512-bit string with a single 1-bit at bit position 190 (23*00,02,40*00)
    [TestCase(190, "c33adbbaaa8375fbd0870270ca428715e55e58926436eb62")]
    // Set 3, vector #191: message = 512-bit string with a single 1-bit at bit position 191 (23*00,01,40*00)
    [TestCase(191, "0c5a703397d8ac69e7d6e5e3b062e450495b8c7574025fda")]
    // Set 3, vector #192: message = 512-bit string with a single 1-bit at bit position 192 (24*00,80,39*00)
    [TestCase(192, "fe6b5e067ddaabbcf3d5db4998fd1a5e49e969de7b8b47ba")]
    // Set 3, vector #193: message = 512-bit string with a single 1-bit at bit position 193 (24*00,40,39*00)
    [TestCase(193, "59bfbee333d37fb981624e064eb36462afad21ec6d80cf66")]
    // Set 3, vector #194: message = 512-bit string with a single 1-bit at bit position 194 (24*00,20,39*00)
    [TestCase(194, "df60d7dbad1304ee5c033faf8e199fa4b9346b72bf78f82c")]
    // Set 3, vector #195: message = 512-bit string with a single 1-bit at bit position 195 (24*00,10,39*00)
    [TestCase(195, "341868c1f675ad22a99a1676a92a3e0bada0764056b3d25e")]
    // Set 3, vector #196: message = 512-bit string with a single 1-bit at bit position 196 (24*00,08,39*00)
    [TestCase(196, "c223233c7004526b23920b0e6da5a3c334daf319c6220597")]
    // Set 3, vector #197: message = 512-bit string with a single 1-bit at bit position 197 (24*00,04,39*00)
    [TestCase(197, "45cee5758ef6b73c6de869ac5b81dd573258cbba38e20679")]
    // Set 3, vector #198: message = 512-bit string with a single 1-bit at bit position 198 (24*00,02,39*00)
    [TestCase(198, "14266d228ff4f04c82602a2377c80974cfae4704cd968205")]
    // Set 3, vector #199: message = 512-bit string with a single 1-bit at bit position 199 (24*00,01,39*00)
    [TestCase(199, "e4df3e9fc213fc93e6d1ff65cf60730bf39039e58907289a")]
    // Set 3, vector #200: message = 512-bit string with a single 1-bit at bit position 200 (25*00,80,38*00)
    [TestCase(200, "5309c4c10882675636c95b9c5ca7b4e14224fc8d65dbb002")]
    // Set 3, vector #201: message = 512-bit string with a single 1-bit at bit position 201 (25*00,40,38*00)
    [TestCase(201, "55993d816eb5a710b11d9c4d0e36f45c02435c3ea2d2cf5c")]
    // Set 3, vector #202: message = 512-bit string with a single 1-bit at bit position 202 (25*00,20,38*00)
    [TestCase(202, "5d68a136ab8a0a4dd63d807cf08f36b32cd15b38d051cc8b")]
    // Set 3, vector #203: message = 512-bit string with a single 1-bit at bit position 203 (25*00,10,38*00)
    [TestCase(203, "a4a958017124ca7b062206ea758784e005922f98fd7f96d1")]
    // Set 3, vector #204: message = 512-bit string with a single 1-bit at bit position 204 (25*00,08,38*00)
    [TestCase(204, "3d81540afd5e22aad96fefc6fa18b49ed457edd78eb7fea6")]
    // Set 3, vector #205: message = 512-bit string with a single 1-bit at bit position 205 (25*00,04,38*00)
    [TestCase(205, "17480099fbb9fd417953fd80a59e4b4a9eb82a63d823d40b")]
    // Set 3, vector #206: message = 512-bit string with a single 1-bit at bit position 206 (25*00,02,38*00)
    [TestCase(206, "f7297f5601957814ffdf21638ec3af675091d89615566a4d")]
    // Set 3, vector #207: message = 512-bit string with a single 1-bit at bit position 207 (25*00,01,38*00)
    [TestCase(207, "6f8276bb3dfc50651c53ce64f7d91ab722e9df2abb38b23b")]
    // Set 3, vector #208: message = 512-bit string with a single 1-bit at bit position 208 (26*00,80,37*00)
    [TestCase(208, "1aa985d633630611aa77eb67efbaa61237d647c5359e20d5")]
    // Set 3, vector #209: message = 512-bit string with a single 1-bit at bit position 209 (26*00,40,37*00)
    [TestCase(209, "ecb58df9d54a0ada99600656139008ab9b9ac03e363098e4")]
    // Set 3, vector #210: message = 512-bit string with a single 1-bit at bit position 210 (26*00,20,37*00)
    [TestCase(210, "3c21ca6cabc8384bbf4f8f1ebe2620af74aced384faf73c6")]
    // Set 3, vector #211: message = 512-bit string with a single 1-bit at bit position 211 (26*00,10,37*00)
    [TestCase(211, "ace5c17532453af5e13475fa6b09266b932d42462b467a70")]
    // Set 3, vector #212: message = 512-bit string with a single 1-bit at bit position 212 (26*00,08,37*00)
    [TestCase(212, "e6fa68e56d1ff50723a117f22193f4498598c08f25194fde")]
    // Set 3, vector #213: message = 512-bit string with a single 1-bit at bit position 213 (26*00,04,37*00)
    [TestCase(213, "91d11bbe454cf7b02e8de61ee84e2a092cdceb685d9f4766")]
    // Set 3, vector #214: message = 512-bit string with a single 1-bit at bit position 214 (26*00,02,37*00)
    [TestCase(214, "e478742a60a30a75364e61391be2a3c63928062555942f2d")]
    // Set 3, vector #215: message = 512-bit string with a single 1-bit at bit position 215 (26*00,01,37*00)
    [TestCase(215, "1dd52cfff84f91243502eaab9cdc68f057ac117c5de79cc9")]
    // Set 3, vector #216: message = 512-bit string with a single 1-bit at bit position 216 (27*00,80,36*00)
    [TestCase(216, "5933f960bee3fab749259cedfde664387904cf51295fbe79")]
    // Set 3, vector #217: message = 512-bit string with a single 1-bit at bit position 217 (27*00,40,36*00)
    [TestCase(217, "441332a4815c852600e26f344ec76bf7b9599f1a62ecd889")]
    // Set 3, vector #218: message = 512-bit string with a single 1-bit at bit position 218 (27*00,20,36*00)
    [TestCase(218, "586139b17ea03348433fbc4837642ac4f9558da3c51faf7c")]
    // Set 3, vector #219: message = 512-bit string with a single 1-bit at bit position 219 (27*00,10,36*00)
    [TestCase(219, "fdddb851990e1f2830f0cfc1f1d09055a3d175df53b2c9f2")]
    // Set 3, vector #220: message = 512-bit string with a single 1-bit at bit position 220 (27*00,08,36*00)
    [TestCase(220, "d8c95c4a0df35edeace105b8737358298b09677e5978da1b")]
    // Set 3, vector #221: message = 512-bit string with a single 1-bit at bit position 221 (27*00,04,36*00)
    [TestCase(221, "19dcd573b585960b5b1899715050072ce52e6cb407ed1024")]
    // Set 3, vector #222: message = 512-bit string with a single 1-bit at bit position 222 (27*00,02,36*00)
    [TestCase(222, "6ee225f075a59474f08398b489fd8848cd19ac2f42b9c92a")]
    // Set 3, vector #223: message = 512-bit string with a single 1-bit at bit position 223 (27*00,01,36*00)
    [TestCase(223, "8278757f0c336f9a59d0b2ec50e53df1ac1ace736b9d0395")]
    // Set 3, vector #224: message = 512-bit string with a single 1-bit at bit position 224 (28*00,80,35*00)
    [TestCase(224, "b8dfdb3ca4a0397f6f932bc2c7bf466fda92898363f5a81a")]
    // Set 3, vector #225: message = 512-bit string with a single 1-bit at bit position 225 (28*00,40,35*00)
    [TestCase(225, "c2f878b92c24b71a2871cc6a2b2ea23f5ce3a60394475994")]
    // Set 3, vector #226: message = 512-bit string with a single 1-bit at bit position 226 (28*00,20,35*00)
    [TestCase(226, "9d0c169d08d7889fa90324c347420fc6d9564314598e375f")]
    // Set 3, vector #227: message = 512-bit string with a single 1-bit at bit position 227 (28*00,10,35*00)
    [TestCase(227, "9f1f33d21228617897b71e7d7f361c8c691872a7e21a9e64")]
    // Set 3, vector #228: message = 512-bit string with a single 1-bit at bit position 228 (28*00,08,35*00)
    [TestCase(228, "6d4460c4217e565f10619038a0c23f387206f26f29d9bce3")]
    // Set 3, vector #229: message = 512-bit string with a single 1-bit at bit position 229 (28*00,04,35*00)
    [TestCase(229, "20329e664518117dd9dd30dbf3de9a1b5aa9ef8293fa9b78")]
    // Set 3, vector #230: message = 512-bit string with a single 1-bit at bit position 230 (28*00,02,35*00)
    [TestCase(230, "eaa7afe52e12f18c1d4b5ad65cde3cc301725df3cac012bd")]
    // Set 3, vector #231: message = 512-bit string with a single 1-bit at bit position 231 (28*00,01,35*00)
    [TestCase(231, "1b0d7a1011980b2a4dab9e8e2ec8abce617307ef379848f1")]
    // Set 3, vector #232: message = 512-bit string with a single 1-bit at bit position 232 (29*00,80,34*00)
    [TestCase(232, "f06e21b047169f9a37520e0ff99648bfc94beee0ec4580b8")]
    // Set 3, vector #233: message = 512-bit string with a single 1-bit at bit position 233 (29*00,40,34*00)
    [TestCase(233, "98316ed5b18038f3d5711e3c3e9d9892def825d8a533d82d")]
    // Set 3, vector #234: message = 512-bit string with a single 1-bit at bit position 234 (29*00,20,34*00)
    [TestCase(234, "60a64cd42814030ec6c1d673c026a2c345457e7d8b6f4501")]
    // Set 3, vector #235: message = 512-bit string with a single 1-bit at bit position 235 (29*00,10,34*00)
    [TestCase(235, "fef228e428734bc4f819097df45d5dfc1c5a304bb1f50879")]
    // Set 3, vector #236: message = 512-bit string with a single 1-bit at bit position 236 (29*00,08,34*00)
    [TestCase(236, "cbf60612326eb2615721736da7326dcbda0ff0fb542b0468")]
    // Set 3, vector #237: message = 512-bit string with a single 1-bit at bit position 237 (29*00,04,34*00)
    [TestCase(237, "0392f96c35d4e66ba4adf7fa3dd4e70f8c110bdaf86b967d")]
    // Set 3, vector #238: message = 512-bit string with a single 1-bit at bit position 238 (29*00,02,34*00)
    [TestCase(238, "db8fde5d1e415811ea9e9befe6965e29a00c2c58601ba701")]
    // Set 3, vector #239: message = 512-bit string with a single 1-bit at bit position 239 (29*00,01,34*00)
    [TestCase(239, "b0324f3b62c4443033a81329d96c42105b1758f46ffbe6aa")]
    // Set 3, vector #240: message = 512-bit string with a single 1-bit at bit position 240 (30*00,80,33*00)
    [TestCase(240, "7172682636b549b1c486431c7363141aa028ef3603735a2c")]
    // Set 3, vector #241: message = 512-bit string with a single 1-bit at bit position 241 (30*00,40,33*00)
    [TestCase(241, "39db9995783ccd9604e8e0bf975d07e3e56630a1bcfae6ab")]
    // Set 3, vector #242: message = 512-bit string with a single 1-bit at bit position 242 (30*00,20,33*00)
    [TestCase(242, "0c85f996543525b7e993da0d92f859f065686214c782fbe4")]
    // Set 3, vector #243: message = 512-bit string with a single 1-bit at bit position 243 (30*00,10,33*00)
    [TestCase(243, "64f633fc78f40378335994ee02f448c789332d83e367f815")]
    // Set 3, vector #244: message = 512-bit string with a single 1-bit at bit position 244 (30*00,08,33*00)
    [TestCase(244, "16a372a2b097edb3b0f5099151f67b7ca660d8c1a1b7dad6")]
    // Set 3, vector #245: message = 512-bit string with a single 1-bit at bit position 245 (30*00,04,33*00)
    [TestCase(245, "a4c7b9b4d400ceb1d011acbea8341d2ad3b8ad48627bdb34")]
    // Set 3, vector #246: message = 512-bit string with a single 1-bit at bit position 246 (30*00,02,33*00)
    [TestCase(246, "9bac39b684cd2b13bd46bed19a2d44df294af9de1764a82e")]
    // Set 3, vector #247: message = 512-bit string with a single 1-bit at bit position 247 (30*00,01,33*00)
    [TestCase(247, "f4a2a73b7e2250c8fd5290af3a3f0da77535721b9490cabc")]
    // Set 3, vector #248: message = 512-bit string with a single 1-bit at bit position 248 (31*00,80,32*00)
    [TestCase(248, "99389ccce43ce77d38f43d300fa8e2afd6c1e6e16a885127")]
    // Set 3, vector #249: message = 512-bit string with a single 1-bit at bit position 249 (31*00,40,32*00)
    [TestCase(249, "88d752d8be0129f6af2c9251654433bd208b612d3f8e61ff")]
    // Set 3, vector #250: message = 512-bit string with a single 1-bit at bit position 250 (31*00,20,32*00)
    [TestCase(250, "4ecaff6783b1e80fe6b25a10ba4797749143d81b4c6665b9")]
    // Set 3, vector #251: message = 512-bit string with a single 1-bit at bit position 251 (31*00,10,32*00)
    [TestCase(251, "9234f26de12471c99824c889e652bc57126bbd3d8c6236a6")]
    // Set 3, vector #252: message = 512-bit string with a single 1-bit at bit position 252 (31*00,08,32*00)
    [TestCase(252, "29bb57ade50ec02c789b1d514f0b8243e1b5c4eca551e44f")]
    // Set 3, vector #253: message = 512-bit string with a single 1-bit at bit position 253 (31*00,04,32*00)
    [TestCase(253, "830b1016126d10e92e2ebc2374ba35de2baa61f4767a70d6")]
    // Set 3, vector #254: message = 512-bit string with a single 1-bit at bit position 254 (31*00,02,32*00)
    [TestCase(254, "85088ea30bf20b96ad60f189103afa82e54b0c3cbf822fd2")]
    // Set 3, vector #255: message = 512-bit string with a single 1-bit at bit position 255 (31*00,01,32*00)
    [TestCase(255, "80e5498ed448eabb2c83226a3f2c34cbf1d2792703e21146")]
    // Set 3, vector #256: message = 512-bit string with a single 1-bit at bit position 256 (32*00,80,31*00)
    [TestCase(256, "8359592563a74a329124f52ba5eedc37895d920b35764ca1")]
    // Set 3, vector #257: message = 512-bit string with a single 1-bit at bit position 257 (32*00,40,31*00)
    [TestCase(257, "4b4b958e8421d349fda3493e1baee3b43c57b22321d27911")]
    // Set 3, vector #258: message = 512-bit string with a single 1-bit at bit position 258 (32*00,20,31*00)
    [TestCase(258, "da4fa78e5b95048aa7b1fb21e12088a4f32c69bd19ce5351")]
    // Set 3, vector #259: message = 512-bit string with a single 1-bit at bit position 259 (32*00,10,31*00)
    [TestCase(259, "0637b526ef445e4ff44a8895c560baae44ad8ed3774d0902")]
    // Set 3, vector #260: message = 512-bit string with a single 1-bit at bit position 260 (32*00,08,31*00)
    [TestCase(260, "d29b044a65bfd0d8964ad7ff338d248417ee0a3cf438074f")]
    // Set 3, vector #261: message = 512-bit string with a single 1-bit at bit position 261 (32*00,04,31*00)
    [TestCase(261, "e96b74ef31be692a396a36321f2bb5684d82ed25d34c93f2")]
    // Set 3, vector #262: message = 512-bit string with a single 1-bit at bit position 262 (32*00,02,31*00)
    [TestCase(262, "29f2c1aea05a842fe8d952e0f8643253c39feb3a459f69a1")]
    // Set 3, vector #263: message = 512-bit string with a single 1-bit at bit position 263 (32*00,01,31*00)
    [TestCase(263, "ba3cbf9e1a77ee59a2c6f71d5e191a4c19c473754d53aa61")]
    // Set 3, vector #264: message = 512-bit string with a single 1-bit at bit position 264 (33*00,80,30*00)
    [TestCase(264, "714c8e84ab51a15b486f860a13959d8f7cfbedf33527ef58")]
    // Set 3, vector #265: message = 512-bit string with a single 1-bit at bit position 265 (33*00,40,30*00)
    [TestCase(265, "2f6d7bed6c2438c9747a9fc64f34ad117fd5e9f7d64b0733")]
    // Set 3, vector #266: message = 512-bit string with a single 1-bit at bit position 266 (33*00,20,30*00)
    [TestCase(266, "eb0382044e03278f8d6e941eb66b0ee48905df57ebe1dd4f")]
    // Set 3, vector #267: message = 512-bit string with a single 1-bit at bit position 267 (33*00,10,30*00)
    [TestCase(267, "d256f340cf2527581073311fdad4d9f9568918fc0559e8f8")]
    // Set 3, vector #268: message = 512-bit string with a single 1-bit at bit position 268 (33*00,08,30*00)
    [TestCase(268, "525dbca2fd2acaf4648856bd7853cd1ea6af7a0be8e773d7")]
    // Set 3, vector #269: message = 512-bit string with a single 1-bit at bit position 269 (33*00,04,30*00)
    [TestCase(269, "0a3847f01271df90294415ed899703cff0eb76539f70cbf3")]
    // Set 3, vector #270: message = 512-bit string with a single 1-bit at bit position 270 (33*00,02,30*00)
    [TestCase(270, "ed3cda480f51fdb9456da9f310a31d881c83843562b90f4f")]
    // Set 3, vector #271: message = 512-bit string with a single 1-bit at bit position 271 (33*00,01,30*00)
    [TestCase(271, "fd477bb0abd3ecb90beb79605677034bac49899dd4415f38")]
    // Set 3, vector #272: message = 512-bit string with a single 1-bit at bit position 272 (34*00,80,29*00)
    [TestCase(272, "19482921bb0bdc61523914c62b1ef6bc35b92ae0e52eab90")]
    // Set 3, vector #273: message = 512-bit string with a single 1-bit at bit position 273 (34*00,40,29*00)
    [TestCase(273, "29fe36a4d34fcab71f8e86901a8b5d8946163c9718f96f44")]
    // Set 3, vector #274: message = 512-bit string with a single 1-bit at bit position 274 (34*00,20,29*00)
    [TestCase(274, "5663450b524565b27d4e64bb2ff18b19bb8884dfc7af84c0")]
    // Set 3, vector #275: message = 512-bit string with a single 1-bit at bit position 275 (34*00,10,29*00)
    [TestCase(275, "f6d24a216e91c8a3b4cf14a2378a0ea93d2596fb1c7ea22b")]
    // Set 3, vector #276: message = 512-bit string with a single 1-bit at bit position 276 (34*00,08,29*00)
    [TestCase(276, "73d3169efa4e55787d5b6a2b301416347b527fa0047b0e48")]
    // Set 3, vector #277: message = 512-bit string with a single 1-bit at bit position 277 (34*00,04,29*00)
    [TestCase(277, "194c11fc723ee0dd0631aa4fed937827eb27d8ee69fbe40e")]
    // Set 3, vector #278: message = 512-bit string with a single 1-bit at bit position 278 (34*00,02,29*00)
    [TestCase(278, "d7ffdd9723c7e30f3ae301ba4beab7b4a601d8471d48ed54")]
    // Set 3, vector #279: message = 512-bit string with a single 1-bit at bit position 279 (34*00,01,29*00)
    [TestCase(279, "30f8c838a8e94bb4b1bd945744013196e87a2206845b42ba")]
    // Set 3, vector #280: message = 512-bit string with a single 1-bit at bit position 280 (35*00,80,28*00)
    [TestCase(280, "5afbd2c5f0aa042aeb9e07b21861abc81c953f366af3467c")]
    // Set 3, vector #281: message = 512-bit string with a single 1-bit at bit position 281 (35*00,40,28*00)
    [TestCase(281, "4144c4e94be9e96f7ecfb6320908d877517bdf31e76b7fef")]
    // Set 3, vector #282: message = 512-bit string with a single 1-bit at bit position 282 (35*00,20,28*00)
    [TestCase(282, "ec38ae508b01fe89d26cb7ca026bf3186dd41daaa396eb7f")]
    // Set 3, vector #283: message = 512-bit string with a single 1-bit at bit position 283 (35*00,10,28*00)
    [TestCase(283, "19a09fda9b99c7f0122aa99d4a1f965bd9e302873b07bba1")]
    // Set 3, vector #284: message = 512-bit string with a single 1-bit at bit position 284 (35*00,08,28*00)
    [TestCase(284, "540d82cfed7ca081a33d1df820e62ca377a5a1cb1c8b367b")]
    // Set 3, vector #285: message = 512-bit string with a single 1-bit at bit position 285 (35*00,04,28*00)
    [TestCase(285, "91fd511a3b39c736912c94f0f8c914c04094e34348ec5574")]
    // Set 3, vector #286: message = 512-bit string with a single 1-bit at bit position 286 (35*00,02,28*00)
    [TestCase(286, "5ad7daa0d5d2ad49668e1d27ccc9f8d5a58b1dcf55ff5e14")]
    // Set 3, vector #287: message = 512-bit string with a single 1-bit at bit position 287 (35*00,01,28*00)
    [TestCase(287, "b85e6af5dcd4c999a2bc1a1d77e05c532536c641c928e17a")]
    // Set 3, vector #288: message = 512-bit string with a single 1-bit at bit position 288 (36*00,80,27*00)
    [TestCase(288, "a94b3d37fc8ba71a70b6edb6c61c76a92716abd43a4095d7")]
    // Set 3, vector #289: message = 512-bit string with a single 1-bit at bit position 289 (36*00,40,27*00)
    [TestCase(289, "cb01e4b1a8e596e6499761a3a1c576ba773438c7de8ff798")]
    // Set 3, vector #290: message = 512-bit string with a single 1-bit at bit position 290 (36*00,20,27*00)
    [TestCase(290, "51ad4b8005a83dd3da7cc432c2277077527970d67f366fc1")]
    // Set 3, vector #291: message = 512-bit string with a single 1-bit at bit position 291 (36*00,10,27*00)
    [TestCase(291, "2e6e56ccf1e4ebb28f6f45b336f7b9dd7d8e05b4539ce5a3")]
    // Set 3, vector #292: message = 512-bit string with a single 1-bit at bit position 292 (36*00,08,27*00)
    [TestCase(292, "3cc1d0192a7679bc1b45f0dbbd42483a6dde26dba05c389c")]
    // Set 3, vector #293: message = 512-bit string with a single 1-bit at bit position 293 (36*00,04,27*00)
    [TestCase(293, "ad19dc4a104d3810ad1aae01284a495c3d98d4f88bdf3d53")]
    // Set 3, vector #294: message = 512-bit string with a single 1-bit at bit position 294 (36*00,02,27*00)
    [TestCase(294, "a81c5d28568550fd6dd9b63ef9c742f4895aeffc09959d4a")]
    // Set 3, vector #295: message = 512-bit string with a single 1-bit at bit position 295 (36*00,01,27*00)
    [TestCase(295, "8a56c45ebaea868b3af6cba6b38c48f0d2603b3129e271b2")]
    // Set 3, vector #296: message = 512-bit string with a single 1-bit at bit position 296 (37*00,80,26*00)
    [TestCase(296, "af5bceaeb4af4a811c41b8de730702de75fb7c3ffe3d23bd")]
    // Set 3, vector #297: message = 512-bit string with a single 1-bit at bit position 297 (37*00,40,26*00)
    [TestCase(297, "df5341fd396610fee6877181fe24a51b0d63b2ec56b1c2d4")]
    // Set 3, vector #298: message = 512-bit string with a single 1-bit at bit position 298 (37*00,20,26*00)
    [TestCase(298, "2a0f413a4f255d6aea619fd24e6edf9154009db39d7c87c8")]
    // Set 3, vector #299: message = 512-bit string with a single 1-bit at bit position 299 (37*00,10,26*00)
    [TestCase(299, "961c365cf2057590992989bdd26786047156fff293083480")]
    // Set 3, vector #300: message = 512-bit string with a single 1-bit at bit position 300 (37*00,08,26*00)
    [TestCase(300, "67c296cf1a1cc669683433fb9245892058172ddf2c9b203b")]
    // Set 3, vector #301: message = 512-bit string with a single 1-bit at bit position 301 (37*00,04,26*00)
    [TestCase(301, "2d792515338f2740ffde35c3f61872cc58d11b5afcf63db4")]
    // Set 3, vector #302: message = 512-bit string with a single 1-bit at bit position 302 (37*00,02,26*00)
    [TestCase(302, "042b6f3312660a93f0a15086678b3679208f9ad75ff9b10c")]
    // Set 3, vector #303: message = 512-bit string with a single 1-bit at bit position 303 (37*00,01,26*00)
    [TestCase(303, "a9d35dc92ce3debbf780e6bef1a1a464a9c33af1e328d8de")]
    // Set 3, vector #304: message = 512-bit string with a single 1-bit at bit position 304 (38*00,80,25*00)
    [TestCase(304, "0b909161b6975627a3071bac7fd1c0adf383003a549814ac")]
    // Set 3, vector #305: message = 512-bit string with a single 1-bit at bit position 305 (38*00,40,25*00)
    [TestCase(305, "70af80de5e72f1df361472258b9e3d2314ffdddcc65faceb")]
    // Set 3, vector #306: message = 512-bit string with a single 1-bit at bit position 306 (38*00,20,25*00)
    [TestCase(306, "5916fc13e409542889553ba8a2add5a65bd9b3e4b593a217")]
    // Set 3, vector #307: message = 512-bit string with a single 1-bit at bit position 307 (38*00,10,25*00)
    [TestCase(307, "3a05d2070a206c93dd651b741011b0e4602a1ce1c4bbe4d1")]
    // Set 3, vector #308: message = 512-bit string with a single 1-bit at bit position 308 (38*00,08,25*00)
    [TestCase(308, "7cec93056e97dd3f3942760cc451f7e64def5fd4c35516a6")]
    // Set 3, vector #309: message = 512-bit string with a single 1-bit at bit position 309 (38*00,04,25*00)
    [TestCase(309, "f287f9adfe6c58719b5650187093608518213fd26b49619e")]
    // Set 3, vector #310: message = 512-bit string with a single 1-bit at bit position 310 (38*00,02,25*00)
    [TestCase(310, "df975a134c12a5ac12a64724ea2eaded50aa0bc662017fac")]
    // Set 3, vector #311: message = 512-bit string with a single 1-bit at bit position 311 (38*00,01,25*00)
    [TestCase(311, "2d90a401cb47093b0f2915ba1e525462f7daa542c0bf28f0")]
    // Set 3, vector #312: message = 512-bit string with a single 1-bit at bit position 312 (39*00,80,24*00)
    [TestCase(312, "22a953a038c248d965e0be5a32555840b195c8de0b4a720e")]
    // Set 3, vector #313: message = 512-bit string with a single 1-bit at bit position 313 (39*00,40,24*00)
    [TestCase(313, "e0b9d2400dee0a8e8c2a1989654de9cb11eb9d0263cde218")]
    // Set 3, vector #314: message = 512-bit string with a single 1-bit at bit position 314 (39*00,20,24*00)
    [TestCase(314, "cdc8a58c6a77c11851cd678368c318892d46f68ac6a3eb19")]
    // Set 3, vector #315: message = 512-bit string with a single 1-bit at bit position 315 (39*00,10,24*00)
    [TestCase(315, "c06e1184ff68ced8fc131ae4603e77bd80aecf1c3a270440")]
    // Set 3, vector #316: message = 512-bit string with a single 1-bit at bit position 316 (39*00,08,24*00)
    [TestCase(316, "9a0faf2dba2fcf30a13d2125b14a03a01587339db040039d")]
    // Set 3, vector #317: message = 512-bit string with a single 1-bit at bit position 317 (39*00,04,24*00)
    [TestCase(317, "4b0efbdaa5b85075bb1be7a20c79b5e0d593dc013b44454a")]
    // Set 3, vector #318: message = 512-bit string with a single 1-bit at bit position 318 (39*00,02,24*00)
    [TestCase(318, "6683fd52ef0664f6a5f5515ccbd125d8f2e5eeac98dd6069")]
    // Set 3, vector #319: message = 512-bit string with a single 1-bit at bit position 319 (39*00,01,24*00)
    [TestCase(319, "3a70d220838a88042ed18aafe8967fe8b4b812be20c22bab")]
    // Set 3, vector #320: message = 512-bit string with a single 1-bit at bit position 320 (40*00,80,23*00)
    [TestCase(320, "af04e702e5eff0211d6409888a17430b620d3a7b907f7591")]
    // Set 3, vector #321: message = 512-bit string with a single 1-bit at bit position 321 (40*00,40,23*00)
    [TestCase(321, "fd83ab6509083693614d721076d2cde86cd06c930b864f5f")]
    // Set 3, vector #322: message = 512-bit string with a single 1-bit at bit position 322 (40*00,20,23*00)
    [TestCase(322, "76c15fab324f666625fd2e55f079ffca3a80b9c6e07bbde5")]
    // Set 3, vector #323: message = 512-bit string with a single 1-bit at bit position 323 (40*00,10,23*00)
    [TestCase(323, "233e46ca0adbd559908c1e28d2f9236ae9e0534cda7e2df3")]
    // Set 3, vector #324: message = 512-bit string with a single 1-bit at bit position 324 (40*00,08,23*00)
    [TestCase(324, "d963140b678efdf92f46bd672b71ba20e717fe53d19941b7")]
    // Set 3, vector #325: message = 512-bit string with a single 1-bit at bit position 325 (40*00,04,23*00)
    [TestCase(325, "0b9ff6902a081c625c01f7a158ce917594bcdc76c90fff9d")]
    // Set 3, vector #326: message = 512-bit string with a single 1-bit at bit position 326 (40*00,02,23*00)
    [TestCase(326, "ebee6bdd2429306153038d807d51ec7adc24415195797479")]
    // Set 3, vector #327: message = 512-bit string with a single 1-bit at bit position 327 (40*00,01,23*00)
    [TestCase(327, "78b4ae3d26bbf0321751430b0ed0993a61cc1d86b5362f11")]
    // Set 3, vector #328: message = 512-bit string with a single 1-bit at bit position 328 (41*00,80,22*00)
    [TestCase(328, "abd9cb67d5a6651d604ce0dc77847009a53f7cea59a927b0")]
    // Set 3, vector #329: message = 512-bit string with a single 1-bit at bit position 329 (41*00,40,22*00)
    [TestCase(329, "d2d0c6072736d5914dc327ac10c7c258efec573a02bd905e")]
    // Set 3, vector #330: message = 512-bit string with a single 1-bit at bit position 330 (41*00,20,22*00)
    [TestCase(330, "3b16848168ca217ad9897073082fa137de8f60c934681065")]
    // Set 3, vector #331: message = 512-bit string with a single 1-bit at bit position 331 (41*00,10,22*00)
    [TestCase(331, "46afd7a1662aeb9126daa6d2c019274d0f59b9b018ab322c")]
    // Set 3, vector #332: message = 512-bit string with a single 1-bit at bit position 332 (41*00,08,22*00)
    [TestCase(332, "ec6dbb67374440e91c3ce1365589d3305d3aa4c73471db85")]
    // Set 3, vector #333: message = 512-bit string with a single 1-bit at bit position 333 (41*00,04,22*00)
    [TestCase(333, "181899e5fbe6fe855737bb4293d4eb4635c2b8939cb03f98")]
    // Set 3, vector #334: message = 512-bit string with a single 1-bit at bit position 334 (41*00,02,22*00)
    [TestCase(334, "6695946fef7cfd5e5334c63ed0cbc64088f6214c32ddb404")]
    // Set 3, vector #335: message = 512-bit string with a single 1-bit at bit position 335 (41*00,01,22*00)
    [TestCase(335, "111ac413465a26923f47f31130578b343934b9c363a163c8")]
    // Set 3, vector #336: message = 512-bit string with a single 1-bit at bit position 336 (42*00,80,21*00)
    [TestCase(336, "4b231a0630eec2e355f456c3cb0e55e845ee912290a5f1ff")]
    // Set 3, vector #337: message = 512-bit string with a single 1-bit at bit position 337 (42*00,40,21*00)
    [TestCase(337, "d9ba1db405d19649d086b56957392f24623131d831c9f2e0")]
    // Set 3, vector #338: message = 512-bit string with a single 1-bit at bit position 338 (42*00,20,21*00)
    [TestCase(338, "c52c6fa31271f9535d26692a8e0dce28d009b199372ae9fb")]
    // Set 3, vector #339: message = 512-bit string with a single 1-bit at bit position 339 (42*00,10,21*00)
    [TestCase(339, "fa9f182795769f892366fbf2f88ee3613439c42c85629ebb")]
    // Set 3, vector #340: message = 512-bit string with a single 1-bit at bit position 340 (42*00,08,21*00)
    [TestCase(340, "88ec5197fb3667bf84ea8a4061e101d91b8f95425e5f3ede")]
    // Set 3, vector #341: message = 512-bit string with a single 1-bit at bit position 341 (42*00,04,21*00)
    [TestCase(341, "731cfd787e951f2325e6e4a441952b82891a4a14cb0e4287")]
    // Set 3, vector #342: message = 512-bit string with a single 1-bit at bit position 342 (42*00,02,21*00)
    [TestCase(342, "787839c42be250f2af2ce151975288dcd7e1b4609f6f06cd")]
    // Set 3, vector #343: message = 512-bit string with a single 1-bit at bit position 343 (42*00,01,21*00)
    [TestCase(343, "0ac720641547b1c697fc1c1601e39d2fd19c73dae2057983")]
    // Set 3, vector #344: message = 512-bit string with a single 1-bit at bit position 344 (43*00,80,20*00)
    [TestCase(344, "92ab64e95c7f75dc9bb93404739677d2ecb1cc1d25bf76c0")]
    // Set 3, vector #345: message = 512-bit string with a single 1-bit at bit position 345 (43*00,40,20*00)
    [TestCase(345, "0d8ef41642d5aea094ce8fb69037d4bc9863d1f04d096e54")]
    // Set 3, vector #346: message = 512-bit string with a single 1-bit at bit position 346 (43*00,20,20*00)
    [TestCase(346, "435fbea59d86f2b6fc71acb661b02ea8f972498dde49fd08")]
    // Set 3, vector #347: message = 512-bit string with a single 1-bit at bit position 347 (43*00,10,20*00)
    [TestCase(347, "85cfd78bfca7fa15d876e39a797e7a0ba6e2b3a1ff8a02e7")]
    // Set 3, vector #348: message = 512-bit string with a single 1-bit at bit position 348 (43*00,08,20*00)
    [TestCase(348, "c9e82939fd6f2b5eb487b9d72312b1cb5bf44a73d37ac33c")]
    // Set 3, vector #349: message = 512-bit string with a single 1-bit at bit position 349 (43*00,04,20*00)
    [TestCase(349, "365ad2efb2c6d9cd6e0dbaca51f9f945a99556eacd7e3283")]
    // Set 3, vector #350: message = 512-bit string with a single 1-bit at bit position 350 (43*00,02,20*00)
    [TestCase(350, "a10f003c7efdde6c262b71a83e21b760221fc95879037204")]
    // Set 3, vector #351: message = 512-bit string with a single 1-bit at bit position 351 (43*00,01,20*00)
    [TestCase(351, "d3c1b609c66123afe036e9485769552092565ef4eef3e755")]
    // Set 3, vector #352: message = 512-bit string with a single 1-bit at bit position 352 (44*00,80,19*00)
    [TestCase(352, "d774abbaba70cec3762d4154c44041998489e85257abccd7")]
    // Set 3, vector #353: message = 512-bit string with a single 1-bit at bit position 353 (44*00,40,19*00)
    [TestCase(353, "5525cf78f7571fa744a57dfb13efa9f785ffe4b4deb0dafb")]
    // Set 3, vector #354: message = 512-bit string with a single 1-bit at bit position 354 (44*00,20,19*00)
    [TestCase(354, "b983b456fa34ab6e445d33cfa21fcad11daaecf86f701eef")]
    // Set 3, vector #355: message = 512-bit string with a single 1-bit at bit position 355 (44*00,10,19*00)
    [TestCase(355, "e4883982cca7ba5e9ca4d7dc8dc855fae6504fa7d4c8f35a")]
    // Set 3, vector #356: message = 512-bit string with a single 1-bit at bit position 356 (44*00,08,19*00)
    [TestCase(356, "17a3715f8c58acd9b7a5b9c86349263ef048a7dc4f9f5c1b")]
    // Set 3, vector #357: message = 512-bit string with a single 1-bit at bit position 357 (44*00,04,19*00)
    [TestCase(357, "368633a26d758dbbc3056bdc3b1c030864034edb49e92abe")]
    // Set 3, vector #358: message = 512-bit string with a single 1-bit at bit position 358 (44*00,02,19*00)
    [TestCase(358, "b7d0ecefed0d1683dc8563b63c6aedea6a0d5cdb2b68d4de")]
    // Set 3, vector #359: message = 512-bit string with a single 1-bit at bit position 359 (44*00,01,19*00)
    [TestCase(359, "9041fbb76324459950969ae2629f3c1dbc5dbb489ffd1163")]
    // Set 3, vector #360: message = 512-bit string with a single 1-bit at bit position 360 (45*00,80,18*00)
    [TestCase(360, "3943c62ef66f975ce0ce4db1abf79e663f408e4700fbfc18")]
    // Set 3, vector #361: message = 512-bit string with a single 1-bit at bit position 361 (45*00,40,18*00)
    [TestCase(361, "d5794f349a4e421923d017e00d2406d239ebac5db702348b")]
    // Set 3, vector #362: message = 512-bit string with a single 1-bit at bit position 362 (45*00,20,18*00)
    [TestCase(362, "d981362708381920467fb77b8096bca571e0092c15d10e1d")]
    // Set 3, vector #363: message = 512-bit string with a single 1-bit at bit position 363 (45*00,10,18*00)
    [TestCase(363, "87215c58c7e26fd4b468112093bc6acd2fe08dc8f73a7cdb")]
    // Set 3, vector #364: message = 512-bit string with a single 1-bit at bit position 364 (45*00,08,18*00)
    [TestCase(364, "6d9d7325d9da999d969b0acc93c4eeb24bf8b16f3a1b0698")]
    // Set 3, vector #365: message = 512-bit string with a single 1-bit at bit position 365 (45*00,04,18*00)
    [TestCase(365, "ae2b15df4cbac24ba38194bf50af066b9fbb96dd0a9077e4")]
    // Set 3, vector #366: message = 512-bit string with a single 1-bit at bit position 366 (45*00,02,18*00)
    [TestCase(366, "d37359f60763eaeea15aece475c9d377562d68bb9bfe84fb")]
    // Set 3, vector #367: message = 512-bit string with a single 1-bit at bit position 367 (45*00,01,18*00)
    [TestCase(367, "8cb7d0480838d9923de15b52f0f9018f1380e92f86e0100c")]
    // Set 3, vector #368: message = 512-bit string with a single 1-bit at bit position 368 (46*00,80,17*00)
    [TestCase(368, "166228f4a5261343a6388cbd80c47950202060ece1140ab6")]
    // Set 3, vector #369: message = 512-bit string with a single 1-bit at bit position 369 (46*00,40,17*00)
    [TestCase(369, "897bea78caee0e60165e7966557b70c9cc0f6363c5a65018")]
    // Set 3, vector #370: message = 512-bit string with a single 1-bit at bit position 370 (46*00,20,17*00)
    [TestCase(370, "2ea61da750566938c938992b1c31e282bb49cbd65a681a37")]
    // Set 3, vector #371: message = 512-bit string with a single 1-bit at bit position 371 (46*00,10,17*00)
    [TestCase(371, "7cb1da380ab9687491eacf474ebc46a6edfdc4cd3904a96a")]
    // Set 3, vector #372: message = 512-bit string with a single 1-bit at bit position 372 (46*00,08,17*00)
    [TestCase(372, "0bb073f53375ed5b74009caf29993a47bdd35840486650ae")]
    // Set 3, vector #373: message = 512-bit string with a single 1-bit at bit position 373 (46*00,04,17*00)
    [TestCase(373, "d2c84b1839eab9143fc520399c02f33b65add2d337e84946")]
    // Set 3, vector #374: message = 512-bit string with a single 1-bit at bit position 374 (46*00,02,17*00)
    [TestCase(374, "816089e1382f48f1814856141b5b7a04d0e97f63fb735937")]
    // Set 3, vector #375: message = 512-bit string with a single 1-bit at bit position 375 (46*00,01,17*00)
    [TestCase(375, "6d9d1f0b5698718a946b18896f098aba28c93af436c43093")]
    // Set 3, vector #376: message = 512-bit string with a single 1-bit at bit position 376 (47*00,80,16*00)
    [TestCase(376, "fc5fa753216c236e55987b3cdf34d03ecb05bd2c38396ee9")]
    // Set 3, vector #377: message = 512-bit string with a single 1-bit at bit position 377 (47*00,40,16*00)
    [TestCase(377, "79c8740446c2b091f398309085e9f27aebe538bf10d1eade")]
    // Set 3, vector #378: message = 512-bit string with a single 1-bit at bit position 378 (47*00,20,16*00)
    [TestCase(378, "d023979e21ac42a5a51e9c0b891ae4dbd491950eeb7cf3df")]
    // Set 3, vector #379: message = 512-bit string with a single 1-bit at bit position 379 (47*00,10,16*00)
    [TestCase(379, "59e2a2f38f2c1ed8627c399ee98deb79da6f24f691a778c2")]
    // Set 3, vector #380: message = 512-bit string with a single 1-bit at bit position 380 (47*00,08,16*00)
    [TestCase(380, "eb1e1687ce062c04404672dc9b99941a7cfb00204ce64dd0")]
    // Set 3, vector #381: message = 512-bit string with a single 1-bit at bit position 381 (47*00,04,16*00)
    [TestCase(381, "e4a17244c78e210d0a7955c2863da22d6fab8d8222f3874d")]
    // Set 3, vector #382: message = 512-bit string with a single 1-bit at bit position 382 (47*00,02,16*00)
    [TestCase(382, "1dcfdb5b0cc796ab5753c20e3c4f1d5258f3725f73667e40")]
    // Set 3, vector #383: message = 512-bit string with a single 1-bit at bit position 383 (47*00,01,16*00)
    [TestCase(383, "fcdc55912f1e13dae3078c45116fd8c5cbbc4d4dd4ce5c4b")]
    // Set 3, vector #384: message = 512-bit string with a single 1-bit at bit position 384 (48*00,80,15*00)
    [TestCase(384, "7093b5aa5ba856d6585d2e28fb016c2aae329380ec136f35")]
    // Set 3, vector #385: message = 512-bit string with a single 1-bit at bit position 385 (48*00,40,15*00)
    [TestCase(385, "4d4b8986a02baad0a5ee9b6de13304a86c0bfa8a6529fbb5")]
    // Set 3, vector #386: message = 512-bit string with a single 1-bit at bit position 386 (48*00,20,15*00)
    [TestCase(386, "906b29c35ed6847eb4c3aa266fee0a82f73d43bfdaf90910")]
    // Set 3, vector #387: message = 512-bit string with a single 1-bit at bit position 387 (48*00,10,15*00)
    [TestCase(387, "4a53902876f43e0798b63c2f94c31f2eebc75717bd335635")]
    // Set 3, vector #388: message = 512-bit string with a single 1-bit at bit position 388 (48*00,08,15*00)
    [TestCase(388, "df7be2b8b49a7e4b60d661cd60b60c3965c22685120b28f2")]
    // Set 3, vector #389: message = 512-bit string with a single 1-bit at bit position 389 (48*00,04,15*00)
    [TestCase(389, "cbe0085f43ed13af5503761a9609eadc449f8e99cb7aaee6")]
    // Set 3, vector #390: message = 512-bit string with a single 1-bit at bit position 390 (48*00,02,15*00)
    [TestCase(390, "3eea2a1fcd0bfe5fdcb64eee1fbcfb1b7038fb0dfbf1d732")]
    // Set 3, vector #391: message = 512-bit string with a single 1-bit at bit position 391 (48*00,01,15*00)
    [TestCase(391, "52f837a595a0e5c4f3e3de9cc67474d8792adba803d89ad7")]
    // Set 3, vector #392: message = 512-bit string with a single 1-bit at bit position 392 (49*00,80,14*00)
    [TestCase(392, "fdfa3c8e78655e93a78e834d9852375177d8186e4d0149f3")]
    // Set 3, vector #393: message = 512-bit string with a single 1-bit at bit position 393 (49*00,40,14*00)
    [TestCase(393, "902bad6123ceb3426b1916dc5d161305a7f0a1b4980d3aaa")]
    // Set 3, vector #394: message = 512-bit string with a single 1-bit at bit position 394 (49*00,20,14*00)
    [TestCase(394, "aea7b706b51b46a373fb9c4317f2647d603915b1d60a53ed")]
    // Set 3, vector #395: message = 512-bit string with a single 1-bit at bit position 395 (49*00,10,14*00)
    [TestCase(395, "3369777bd3677337d2dad8ff564cd7aba0d25081ab783d04")]
    // Set 3, vector #396: message = 512-bit string with a single 1-bit at bit position 396 (49*00,08,14*00)
    [TestCase(396, "7f65aeaa8dc56ee4ba0dd19d586263d54508e0800ac27ef2")]
    // Set 3, vector #397: message = 512-bit string with a single 1-bit at bit position 397 (49*00,04,14*00)
    [TestCase(397, "3cfa71db478ce64b0a1f58c0035457dd31b29165926ae102")]
    // Set 3, vector #398: message = 512-bit string with a single 1-bit at bit position 398 (49*00,02,14*00)
    [TestCase(398, "a4688783eb428d51ac25f3823025f8f1adad0de091679f30")]
    // Set 3, vector #399: message = 512-bit string with a single 1-bit at bit position 399 (49*00,01,14*00)
    [TestCase(399, "491ee7f27e50ec5a886c9242a8b883331772b2f7e972b9f4")]
    // Set 3, vector #400: message = 512-bit string with a single 1-bit at bit position 400 (50*00,80,13*00)
    [TestCase(400, "5098ed5b5abe33d873129a9e928e2bb20bdd6d139f63c815")]
    // Set 3, vector #401: message = 512-bit string with a single 1-bit at bit position 401 (50*00,40,13*00)
    [TestCase(401, "118cccc2fa8c9d3f6d7630ccdb072c5277efe618d54956c8")]
    // Set 3, vector #402: message = 512-bit string with a single 1-bit at bit position 402 (50*00,20,13*00)
    [TestCase(402, "37a2002f9271fbfa9642574497eed65995d9fe3fd3cf6620")]
    // Set 3, vector #403: message = 512-bit string with a single 1-bit at bit position 403 (50*00,10,13*00)
    [TestCase(403, "0e4aac44f7d974a8231ce0dda49814c6c44ddb8db40a2198")]
    // Set 3, vector #404: message = 512-bit string with a single 1-bit at bit position 404 (50*00,08,13*00)
    [TestCase(404, "53e35a1ef2d10e7354b78b7a93a47859b536f5aa68f3acdb")]
    // Set 3, vector #405: message = 512-bit string with a single 1-bit at bit position 405 (50*00,04,13*00)
    [TestCase(405, "50a6e3dedfedcd505aba301a55f1393bfec30b3df524f7e5")]
    // Set 3, vector #406: message = 512-bit string with a single 1-bit at bit position 406 (50*00,02,13*00)
    [TestCase(406, "0b0bd4c7bce4df69cf4a714be3a967e3c523ec588bace9f7")]
    // Set 3, vector #407: message = 512-bit string with a single 1-bit at bit position 407 (50*00,01,13*00)
    [TestCase(407, "e08647c942c341198a17c487c06998a63a977875653898bf")]
    // Set 3, vector #408: message = 512-bit string with a single 1-bit at bit position 408 (51*00,80,12*00)
    [TestCase(408, "d94fe91fadf1edbaabaedc1ec1c046057196e47aa04aa1a4")]
    // Set 3, vector #409: message = 512-bit string with a single 1-bit at bit position 409 (51*00,40,12*00)
    [TestCase(409, "0b186e80d86e65e93141530dd6744d13d88e876ca11a4432")]
    // Set 3, vector #410: message = 512-bit string with a single 1-bit at bit position 410 (51*00,20,12*00)
    [TestCase(410, "a93288bb32673ad9e98604afc67bc9a4da49addeac9d0f29")]
    // Set 3, vector #411: message = 512-bit string with a single 1-bit at bit position 411 (51*00,10,12*00)
    [TestCase(411, "a0d7ef062549c43cd517247a7c9a3a9c0c4870d8277ea579")]
    // Set 3, vector #412: message = 512-bit string with a single 1-bit at bit position 412 (51*00,08,12*00)
    [TestCase(412, "905cbf887be1e91bc5d46cd84bc40ff66870a190e6359796")]
    // Set 3, vector #413: message = 512-bit string with a single 1-bit at bit position 413 (51*00,04,12*00)
    [TestCase(413, "e83feed8caa8514cd98503c9a5d227a585162cae8c13aa85")]
    // Set 3, vector #414: message = 512-bit string with a single 1-bit at bit position 414 (51*00,02,12*00)
    [TestCase(414, "2cd25ee28db5d29aa5563081e1de0bdca2230f4023881cc7")]
    // Set 3, vector #415: message = 512-bit string with a single 1-bit at bit position 415 (51*00,01,12*00)
    [TestCase(415, "d32cbd62565cafbf0a9f803d38f4d228fbdda9a49e96ba81")]
    // Set 3, vector #416: message = 512-bit string with a single 1-bit at bit position 416 (52*00,80,11*00)
    [TestCase(416, "f97910076bfbfae0e6883d213193e9b7aac68bc19833239d")]
    // Set 3, vector #417: message = 512-bit string with a single 1-bit at bit position 417 (52*00,40,11*00)
    [TestCase(417, "db4addda17530ea1acc1d948d6e4a5fabee357725de03082")]
    // Set 3, vector #418: message = 512-bit string with a single 1-bit at bit position 418 (52*00,20,11*00)
    [TestCase(418, "68f56b1c8797b5add1e60a370a5b77112d6399e48e8bddc3")]
    // Set 3, vector #419: message = 512-bit string with a single 1-bit at bit position 419 (52*00,10,11*00)
    [TestCase(419, "85197dcbae654074c80a0d80c8ceb22039eefa8c190d4f07")]
    // Set 3, vector #420: message = 512-bit string with a single 1-bit at bit position 420 (52*00,08,11*00)
    [TestCase(420, "e1a4002e2182a82e1f0ca87886df36e7a960f9722c28f391")]
    // Set 3, vector #421: message = 512-bit string with a single 1-bit at bit position 421 (52*00,04,11*00)
    [TestCase(421, "1ae5d84c3747d5f7936257d295c96408506ebc89b18d3eda")]
    // Set 3, vector #422: message = 512-bit string with a single 1-bit at bit position 422 (52*00,02,11*00)
    [TestCase(422, "2eee023e182da6ca9656db8acf494f08ac52a4b9af04d74c")]
    // Set 3, vector #423: message = 512-bit string with a single 1-bit at bit position 423 (52*00,01,11*00)
    [TestCase(423, "5098f7068a07a085e11f5de9559a80f895614cfa754b08bb")]
    // Set 3, vector #424: message = 512-bit string with a single 1-bit at bit position 424 (53*00,80,10*00)
    [TestCase(424, "b75e545ab80756d57796147de93fa5ccc4d9e147dc17149a")]
    // Set 3, vector #425: message = 512-bit string with a single 1-bit at bit position 425 (53*00,40,10*00)
    [TestCase(425, "54c743e9709468d27848bcbbd0cf55fdbfd665e956571e4c")]
    // Set 3, vector #426: message = 512-bit string with a single 1-bit at bit position 426 (53*00,20,10*00)
    [TestCase(426, "69b34bfba379ee5bae4914737b0bf63ab490e4ce08060ed1")]
    // Set 3, vector #427: message = 512-bit string with a single 1-bit at bit position 427 (53*00,10,10*00)
    [TestCase(427, "6de72f5fe8a3fc41a7e76453d28624ac3f1e60ac7d45e8bf")]
    // Set 3, vector #428: message = 512-bit string with a single 1-bit at bit position 428 (53*00,08,10*00)
    [TestCase(428, "765cc7df0bf893481eea7791ad31c57c22495a822c02d414")]
    // Set 3, vector #429: message = 512-bit string with a single 1-bit at bit position 429 (53*00,04,10*00)
    [TestCase(429, "f12184ab0e2fd89cb6a1eeafdebce7472abb1a25774a9c64")]
    // Set 3, vector #430: message = 512-bit string with a single 1-bit at bit position 430 (53*00,02,10*00)
    [TestCase(430, "05840e354198d6c292783b330aff492ae4c03589d6b90c4f")]
    // Set 3, vector #431: message = 512-bit string with a single 1-bit at bit position 431 (53*00,01,10*00)
    [TestCase(431, "b084ecf197dd0d632b855e4769d6e7fdd3b7ec28438c8d06")]
    // Set 3, vector #432: message = 512-bit string with a single 1-bit at bit position 432 (54*00,80, 9*00)
    [TestCase(432, "b32792215f1914f69531d355b43bdf7f73181205eb2ee448")]
    // Set 3, vector #433: message = 512-bit string with a single 1-bit at bit position 433 (54*00,40, 9*00)
    [TestCase(433, "5eb98af11a3805ab7ab3cfa76e7b26a8a017b079e313fd9e")]
    // Set 3, vector #434: message = 512-bit string with a single 1-bit at bit position 434 (54*00,20, 9*00)
    [TestCase(434, "a7637114e92d788d0c59f76821ffe13773580c9a970867fc")]
    // Set 3, vector #435: message = 512-bit string with a single 1-bit at bit position 435 (54*00,10, 9*00)
    [TestCase(435, "7ecde04d98a448466753e0e0fe788ffaab0f99c645797e35")]
    // Set 3, vector #436: message = 512-bit string with a single 1-bit at bit position 436 (54*00,08, 9*00)
    [TestCase(436, "1cc41121392e425e8b6b2923b42e10e8b0458c606613fb5c")]
    // Set 3, vector #437: message = 512-bit string with a single 1-bit at bit position 437 (54*00,04, 9*00)
    [TestCase(437, "dc15114c3c4301b8b83b93c94b3ae303294f1b6a1c6eedce")]
    // Set 3, vector #438: message = 512-bit string with a single 1-bit at bit position 438 (54*00,02, 9*00)
    [TestCase(438, "bde2b01d165f9d8a23db9e37aae800596f7ddcc9af801b2f")]
    // Set 3, vector #439: message = 512-bit string with a single 1-bit at bit position 439 (54*00,01, 9*00)
    [TestCase(439, "c90148053e2f7b466305cfad4671f42464022a8281bf20c2")]
    // Set 3, vector #440: message = 512-bit string with a single 1-bit at bit position 440 (55*00,80, 8*00)
    [TestCase(440, "461da265e259fecbe8a6a868159c98e7cc54a7f57066c61c")]
    // Set 3, vector #441: message = 512-bit string with a single 1-bit at bit position 441 (55*00,40, 8*00)
    [TestCase(441, "4c853e7d3e3452c6fe8ab7dd2335f2b909c74d827551a2c8")]
    // Set 3, vector #442: message = 512-bit string with a single 1-bit at bit position 442 (55*00,20, 8*00)
    [TestCase(442, "79f5cdce0543c0887b6c395aeab898019e04c896c10d7bec")]
    // Set 3, vector #443: message = 512-bit string with a single 1-bit at bit position 443 (55*00,10, 8*00)
    [TestCase(443, "ff01d7cd5de636228245303128955cdebbf1f9bcfc8eaa75")]
    // Set 3, vector #444: message = 512-bit string with a single 1-bit at bit position 444 (55*00,08, 8*00)
    [TestCase(444, "d61fb9842c4dafcdae7ffa311f27c6c588e6288e6f9df317")]
    // Set 3, vector #445: message = 512-bit string with a single 1-bit at bit position 445 (55*00,04, 8*00)
    [TestCase(445, "f3c8ca152721eee1a37ad593431c2274bd5fdd7d92e5c03e")]
    // Set 3, vector #446: message = 512-bit string with a single 1-bit at bit position 446 (55*00,02, 8*00)
    [TestCase(446, "06819d5441a9931bc9f4144207703464a1c1c9388986b5f3")]
    // Set 3, vector #447: message = 512-bit string with a single 1-bit at bit position 447 (55*00,01, 8*00)
    [TestCase(447, "7ec464b5394c538bfef13adfed99cd6f4653977af7dcb42e")]
    // Set 3, vector #448: message = 512-bit string with a single 1-bit at bit position 448 (56*00,80, 7*00)
    [TestCase(448, "8d6a4a42ba74bb799997a93de95a23da2e671b3c05d37345")]
    // Set 3, vector #449: message = 512-bit string with a single 1-bit at bit position 449 (56*00,40, 7*00)
    [TestCase(449, "fc276a165070079322b0070428685aa123acf09a8e2776ef")]
    // Set 3, vector #450: message = 512-bit string with a single 1-bit at bit position 450 (56*00,20, 7*00)
    [TestCase(450, "11779afb63de9681422e70a7943a2665b27defee1588024b")]
    // Set 3, vector #451: message = 512-bit string with a single 1-bit at bit position 451 (56*00,10, 7*00)
    [TestCase(451, "5e9263c91612944d486707a87890ea72fa223744e3377a06")]
    // Set 3, vector #452: message = 512-bit string with a single 1-bit at bit position 452 (56*00,08, 7*00)
    [TestCase(452, "34723f5581e4ea43165e543e334a2c8a8beb179c1562f6ac")]
    // Set 3, vector #453: message = 512-bit string with a single 1-bit at bit position 453 (56*00,04, 7*00)
    [TestCase(453, "94931aff6b0b7c1f98714f26fff150303cc7015c05805ba3")]
    // Set 3, vector #454: message = 512-bit string with a single 1-bit at bit position 454 (56*00,02, 7*00)
    [TestCase(454, "3ac096c54a82b77c81a7d2cec99bfbd0b027865b5b69c355")]
    // Set 3, vector #455: message = 512-bit string with a single 1-bit at bit position 455 (56*00,01, 7*00)
    [TestCase(455, "ef10991ebcf73a2d52b8ea4a1e4b9c1910e6b1381de720ea")]
    // Set 3, vector #456: message = 512-bit string with a single 1-bit at bit position 456 (57*00,80, 6*00)
    [TestCase(456, "9ea92ff697f71f7914dfbd68968378e6a9d92934bddc345c")]
    // Set 3, vector #457: message = 512-bit string with a single 1-bit at bit position 457 (57*00,40, 6*00)
    [TestCase(457, "8f65512c4a462146b49fd5e529dbec31f2c5f50d17c748e9")]
    // Set 3, vector #458: message = 512-bit string with a single 1-bit at bit position 458 (57*00,20, 6*00)
    [TestCase(458, "8388826771fe379a66eab5a0ce650651b59e86f5db75ae76")]
    // Set 3, vector #459: message = 512-bit string with a single 1-bit at bit position 459 (57*00,10, 6*00)
    [TestCase(459, "55509d3b84d576228be5ec68ab5195128736de5684b9f291")]
    // Set 3, vector #460: message = 512-bit string with a single 1-bit at bit position 460 (57*00,08, 6*00)
    [TestCase(460, "2fe71cf54869c9d580a5892ca17d203b78a6d754047405d6")]
    // Set 3, vector #461: message = 512-bit string with a single 1-bit at bit position 461 (57*00,04, 6*00)
    [TestCase(461, "cd19808d9cf3055b8a0a45a5abf137c444bc25e4fd0cb038")]
    // Set 3, vector #462: message = 512-bit string with a single 1-bit at bit position 462 (57*00,02, 6*00)
    [TestCase(462, "5a6f82a6ef698ae7251d0568de3b36d681f484bda17599a3")]
    // Set 3, vector #463: message = 512-bit string with a single 1-bit at bit position 463 (57*00,01, 6*00)
    [TestCase(463, "09458b38af55b5dca0943dc2c06c59bf72d965d990d4f31e")]
    // Set 3, vector #464: message = 512-bit string with a single 1-bit at bit position 464 (58*00,80, 5*00)
    [TestCase(464, "2cf55f432e5d7a78e7758252d5823d7ba63938945aafeb90")]
    // Set 3, vector #465: message = 512-bit string with a single 1-bit at bit position 465 (58*00,40, 5*00)
    [TestCase(465, "7a3ea92b93057e37ea5f15f81abb42070c868d0af699bcfc")]
    // Set 3, vector #466: message = 512-bit string with a single 1-bit at bit position 466 (58*00,20, 5*00)
    [TestCase(466, "78a7aa0ef7e673511287729fe8174b514bade9d171df9a90")]
    // Set 3, vector #467: message = 512-bit string with a single 1-bit at bit position 467 (58*00,10, 5*00)
    [TestCase(467, "df99878610f2223313d3b361363d2eaac0457f84c3adc945")]
    // Set 3, vector #468: message = 512-bit string with a single 1-bit at bit position 468 (58*00,08, 5*00)
    [TestCase(468, "1abdcedda4292f9b6274b11f4a212dbf66495ff3c0159835")]
    // Set 3, vector #469: message = 512-bit string with a single 1-bit at bit position 469 (58*00,04, 5*00)
    [TestCase(469, "49c59d3982d0540092e5224de77fd587c2b8c7b50fed988a")]
    // Set 3, vector #470: message = 512-bit string with a single 1-bit at bit position 470 (58*00,02, 5*00)
    [TestCase(470, "57025e2c16e6a58c3267852621fffc470a908a4626acb124")]
    // Set 3, vector #471: message = 512-bit string with a single 1-bit at bit position 471 (58*00,01, 5*00)
    [TestCase(471, "4ba406fa4b3f2a449f72a7a8cf1343689b9856ff53a4a1a6")]
    // Set 3, vector #472: message = 512-bit string with a single 1-bit at bit position 472 (59*00,80, 4*00)
    [TestCase(472, "d05654740a2e305b39d6b02a20c0c57cf94deb1e0b128a43")]
    // Set 3, vector #473: message = 512-bit string with a single 1-bit at bit position 473 (59*00,40, 4*00)
    [TestCase(473, "120afb71dab95ac0c8ce8ca25ee41e514873e0ca0c6c76d6")]
    // Set 3, vector #474: message = 512-bit string with a single 1-bit at bit position 474 (59*00,20, 4*00)
    [TestCase(474, "a3c64cb10c15c58b3be8a8204af9083af966a5386b84e94f")]
    // Set 3, vector #475: message = 512-bit string with a single 1-bit at bit position 475 (59*00,10, 4*00)
    [TestCase(475, "32f5b1fd13659e0d952e2790d3f87e86e3faa9e62d8e772e")]
    // Set 3, vector #476: message = 512-bit string with a single 1-bit at bit position 476 (59*00,08, 4*00)
    [TestCase(476, "ffcaeb301ba6a4d120fb4918a8301e4dd5fb4a199f507466")]
    // Set 3, vector #477: message = 512-bit string with a single 1-bit at bit position 477 (59*00,04, 4*00)
    [TestCase(477, "e2cb80f3c7951dd771a0fa928bc03ff5acd8f4c8562cfc84")]
    // Set 3, vector #478: message = 512-bit string with a single 1-bit at bit position 478 (59*00,02, 4*00)
    [TestCase(478, "da2dbf43f4c2e0f9b7be6e7cded36abeda6c9e75b8e1f8a5")]
    // Set 3, vector #479: message = 512-bit string with a single 1-bit at bit position 479 (59*00,01, 4*00)
    [TestCase(479, "1aed9fe7f48524cb478b75fdb524f21c0492a15481907834")]
    // Set 3, vector #480: message = 512-bit string with a single 1-bit at bit position 480 (60*00,80, 3*00)
    [TestCase(480, "86a2d3e2904b73d5085415c7bf00df8f3e862e2506b6078a")]
    // Set 3, vector #481: message = 512-bit string with a single 1-bit at bit position 481 (60*00,40, 3*00)
    [TestCase(481, "66e817dd374b3eadc51846153b5737eb0e5b3cbab8ff2b8b")]
    // Set 3, vector #482: message = 512-bit string with a single 1-bit at bit position 482 (60*00,20, 3*00)
    [TestCase(482, "1ecf1e8c6061868a2a97c8e352e2c55fa740862335796467")]
    // Set 3, vector #483: message = 512-bit string with a single 1-bit at bit position 483 (60*00,10, 3*00)
    [TestCase(483, "a078de9dcda0c8c62edaac4546dc1f644623a8978c238bf4")]
    // Set 3, vector #484: message = 512-bit string with a single 1-bit at bit position 484 (60*00,08, 3*00)
    [TestCase(484, "d99653b1b1223d1d8c92a3ad442541661f0c1f9bd71ee55c")]
    // Set 3, vector #485: message = 512-bit string with a single 1-bit at bit position 485 (60*00,04, 3*00)
    [TestCase(485, "23d8a9f9098cc6f5b31b537e363e2dd5702bf7395415b01b")]
    // Set 3, vector #486: message = 512-bit string with a single 1-bit at bit position 486 (60*00,02, 3*00)
    [TestCase(486, "55f82191817fabe8d1f3024a13ef0d3825c6a3ebefeb94e8")]
    // Set 3, vector #487: message = 512-bit string with a single 1-bit at bit position 487 (60*00,01, 3*00)
    [TestCase(487, "d5ca5f8b803e4c8a9124672f0659ea48d2710e4e3e25fdb8")]
    // Set 3, vector #488: message = 512-bit string with a single 1-bit at bit position 488 (61*00,80, 2*00)
    [TestCase(488, "52b854d7fe6386daf7d801d6fc44d16ea9a6830b622fa0a9")]
    // Set 3, vector #489: message = 512-bit string with a single 1-bit at bit position 489 (61*00,40, 2*00)
    [TestCase(489, "9de1792122d4c58be62ae588def8ff712859d1d0917f007a")]
    // Set 3, vector #490: message = 512-bit string with a single 1-bit at bit position 490 (61*00,20, 2*00)
    [TestCase(490, "662889aa693cf8d9706593a06f16ee0f7b728672ca49727d")]
    // Set 3, vector #491: message = 512-bit string with a single 1-bit at bit position 491 (61*00,10, 2*00)
    [TestCase(491, "0d6a2f9319a49b1d24186a61cead768dbcb0bc9e0c2341a7")]
    // Set 3, vector #492: message = 512-bit string with a single 1-bit at bit position 492 (61*00,08, 2*00)
    [TestCase(492, "49ed631dc6e86459868e52731232e0343bad2d5c4ccd8732")]
    // Set 3, vector #493: message = 512-bit string with a single 1-bit at bit position 493 (61*00,04, 2*00)
    [TestCase(493, "99b9954947221b86c525724518648380425dbee4cd41fbf9")]
    // Set 3, vector #494: message = 512-bit string with a single 1-bit at bit position 494 (61*00,02, 2*00)
    [TestCase(494, "93f8a55dbba5722db9b5721d0081796afb17f7cbfdf2116e")]
    // Set 3, vector #495: message = 512-bit string with a single 1-bit at bit position 495 (61*00,01, 2*00)
    [TestCase(495, "eb800cb0c7f76ea5a69c50dfe03a3bb56e76be73824d9fed")]
    // Set 3, vector #496: message = 512-bit string with a single 1-bit at bit position 496 (62*00,80, 1*00)
    [TestCase(496, "27e6c1a7275d51ac93cbcab6d4c1b7a3015525b7dd1cee75")]
    // Set 3, vector #497: message = 512-bit string with a single 1-bit at bit position 497 (62*00,40, 1*00)
    [TestCase(497, "ce31310771cfccb8800dbe43c017ef3c8a9b99e7690df9b7")]
    // Set 3, vector #498: message = 512-bit string with a single 1-bit at bit position 498 (62*00,20, 1*00)
    [TestCase(498, "4a720a2f5b25cfa549de5fe1cd8dd21c30221e6d847dce8c")]
    // Set 3, vector #499: message = 512-bit string with a single 1-bit at bit position 499 (62*00,10, 1*00)
    [TestCase(499, "c7578513006eacd938778d0365235ea1179e160d283d3aa1")]
    // Set 3, vector #500: message = 512-bit string with a single 1-bit at bit position 500 (62*00,08, 1*00)
    [TestCase(500, "d2de91d0158b2e63e768e17403e4184a2b27e8e2cc8bfbf3")]
    // Set 3, vector #501: message = 512-bit string with a single 1-bit at bit position 501 (62*00,04, 1*00)
    [TestCase(501, "26a532ea1d835a792f77db574a7ddd13e1aa4abbfdb0aa39")]
    // Set 3, vector #502: message = 512-bit string with a single 1-bit at bit position 502 (62*00,02, 1*00)
    [TestCase(502, "96df3bd657e0b6f6f6381accd223c24bb25931b689c56a89")]
    // Set 3, vector #503: message = 512-bit string with a single 1-bit at bit position 503 (62*00,01, 1*00)
    [TestCase(503, "7d4503caaf66af13a89a935eb7e8160f824b58366ee922a9")]
    // Set 3, vector #504: message = 512-bit string with a single 1-bit at bit position 504 (63*00,80, 0*00)
    [TestCase(504, "04a3161f590621ed766f2e7b9c06e8861a15f9e8589c4b43")]
    // Set 3, vector #505: message = 512-bit string with a single 1-bit at bit position 505 (63*00,40, 0*00)
    [TestCase(505, "669edd653a522b124aacb668b02743279a0281a2f059be6c")]
    // Set 3, vector #506: message = 512-bit string with a single 1-bit at bit position 506 (63*00,20, 0*00)
    [TestCase(506, "5409d5ae9d4dfb198880ba001bc71fc235d3cdbce440ed15")]
    // Set 3, vector #507: message = 512-bit string with a single 1-bit at bit position 507 (63*00,10, 0*00)
    [TestCase(507, "367067aada914e6b3bd43eefce16c2832c684756b3b0f4cf")]
    // Set 3, vector #508: message = 512-bit string with a single 1-bit at bit position 508 (63*00,08, 0*00)
    [TestCase(508, "d8b0daa9f3c806be263961d12a6b457ed1cc2e7750560ee3")]
    // Set 3, vector #509: message = 512-bit string with a single 1-bit at bit position 509 (63*00,04, 0*00)
    [TestCase(509, "362204625952ad8eb255b029a5c073aa8efdf1c67bcfdfb2")]
    // Set 3, vector #510: message = 512-bit string with a single 1-bit at bit position 510 (63*00,02, 0*00)
    [TestCase(510, "3ce31fd4459880c9de83ec89b425746dd9e1085a0e9660ff")]
    // Set 3, vector #511: message = 512-bit string with a single 1-bit at bit position 511 (63*00,01, 0*00)
    [TestCase(511, "0f77c92a36269fbae744fd34a9c68f21548f5df6b27ef2aa")]
    [Test]
    public void Set3_Single1Bit(int bitPosition, string expected)
    {
        byte[] input = new byte[64];
        input[bitPosition / 8] = (byte)(0x80 >> (bitPosition % 8));

        Assert.That(
            new Tiger2().ComputeHash(input).ToHexString(),
            Is.EqualTo(expected));
    }

    // Set 4, vector #0: message=192 zero bits, hashed 100000 times
    [Test]
    public void Set4_Iterated100000Times()
    {
        byte[] input = new byte[24];
        byte[] hash = new Tiger2().ComputeHash(input);

        Assert.That(
            hash.ToHexString(),
            Is.EqualTo("1de8974fa4cbe84a99fd35f7faf6f12ba07bcd6e4d8e745b"));

        for (int i = 1; i < 100_000; i++)
        {
            hash = new Tiger2().ComputeHash(hash);
        }

        Assert.That(hash.ToHexString(), Is.EqualTo("f7948e9054736d824e1f2807122f020aa270903f82c611cf"));
    }
}
