// Spec v0.2 §3.3.2 and §3.3.6 file names (threat model F1).

#include "twolink/transfer/names.hpp"

#include <string>

#include <gtest/gtest.h>

#include "twolink/core/utf8.hpp"
#include "twolink/transfer/payloads.hpp"

namespace twolink::transfer {
namespace {

// The result must be one safe component on every platform.
void expect_safe(const std::string& local) {
  EXPECT_FALSE(local.empty());
  EXPECT_LE(local.size(), kMaxLocalName + 1);  // + an optional '_' prefix
  EXPECT_TRUE(is_valid_utf8(local)) << local;
  EXPECT_NE(local, ".");
  EXPECT_NE(local, "..");
  for (const char c : local) {
    const auto u = static_cast<unsigned char>(c);
    EXPECT_FALSE(u < 0x20 || u == 0x7F) << local;
    EXPECT_EQ(std::string("<>:\"|?*/\\").find(c), std::string::npos) << local;
  }
  EXPECT_NE(local.back(), '.');
  EXPECT_NE(local.back(), ' ');
}

TEST(TransferNames, F1_PlainNamesUnchanged) {
  for (const char* n : {"report.pdf", "a", "archive.tar.gz", ".bashrc", "My Photo 1.jpg",
                        "\xC3\xA9t\xC3\xA9.txt", "\xE6\x96\x87\xE4\xBB\xB6.doc", "-rf", "~"}) {
    EXPECT_EQ(local_file_name(n), n);
  }
}

TEST(TransferNames, F1_WindowsCharactersReplaced) {
  EXPECT_EQ(local_file_name("a:b"), "a_b");
  EXPECT_EQ(local_file_name("C:x"), "C_x");
  EXPECT_EQ(local_file_name("what?.txt"), "what_.txt");
  EXPECT_EQ(local_file_name("<>:\"|?*"), "_______");
}

TEST(TransferNames, F1_TrailingDotsAndSpaces) {
  EXPECT_EQ(local_file_name("a."), "a");
  EXPECT_EQ(local_file_name("a. . "), "a");
  EXPECT_EQ(local_file_name("..."), "file");
  EXPECT_EQ(local_file_name(" "), "file");
  EXPECT_EQ(local_file_name("..a"), "..a");
}

TEST(TransferNames, F1_ReservedDeviceNames) {
  for (const char* n : {"CON", "con", "Con.txt", "PRN", "AUX.tar.gz", "NUL", "nul.", "COM1",
                        "com9.log", "LPT1", "lpt9", "CON .txt"}) {
    const std::string local = local_file_name(n);
    EXPECT_EQ(local.front(), '_') << n;
    expect_safe(local);
  }
  for (const char* n : {"CONSOLE", "COM0", "COM10", "LPT", "nul2", "xcon", "aux_"}) {
    EXPECT_EQ(local_file_name(n), n);
  }
}

TEST(TransferNames, F1_TempFileLookalike) {
  EXPECT_EQ(local_file_name(".2link-00.part"), "_.2link-00.part");
}

TEST(TransferNames, F1_UnicodeTricks) {
  // "evil<RLO>fdp.exe" displays as "evilexe.pdf".
  EXPECT_EQ(local_file_name("evil\xE2\x80\xAE" "fdp.exe"), "evil_fdp.exe");
  EXPECT_EQ(local_file_name("a\xE2\x81\xA6" "b"), "a_b");    // U+2066
  EXPECT_EQ(local_file_name("a\xC2\x85" "b"), "a_b");        // U+0085 (C1)
  EXPECT_EQ(local_file_name("a\xE2\x80\x8B" "b"), "a\xE2\x80\x8B" "b");  // ZWSP kept
}

TEST(TransferNames, F1_LongNamesKeepExtension) {
  const std::string stem(300, 'x');
  const std::string local = local_file_name(stem + ".pdf");
  EXPECT_EQ(local.size(), kMaxLocalName);
  EXPECT_TRUE(local.ends_with(".pdf"));
  // A long "extension" is not kept.
  const std::string local2 = local_file_name("a." + std::string(250, 'y'));
  EXPECT_EQ(local2.size(), kMaxLocalName);
  // Cutting never splits a UTF-8 sequence.
  std::string wide;
  for (int i = 0; i < 85; ++i) wide += "\xE6\x96\x87";  // 255 bytes
  const std::string local3 = local_file_name(wide);
  EXPECT_TRUE(is_valid_utf8(local3));
  EXPECT_LE(local3.size(), kMaxLocalName);
  EXPECT_EQ(local3.size() % 3, 0u);
}

TEST(TransferNames, F1_MaliciousCorpusIsAlwaysSafe) {
  // Every wire-valid name maps to a safe component (invalid ones never get here).
  for (const char* n : {"..a", "a..", "...", "CON", "a:b", "x y ", "\\", "%00", "%2e%2e%2f",
                        "a\xE2\x80\xAE", "  ", ". .", "nul.txt.", "com1 "}) {
    if (!is_valid_file_name(n)) continue;
    expect_safe(local_file_name(n));
  }
  expect_safe(local_file_name(std::string(kMaxFileName, '.')));
  expect_safe(local_file_name(std::string(kMaxFileName, 'a')));
}

TEST(TransferNames, F2_NumberedNames) {
  EXPECT_EQ(numbered_name("a.txt", 0), "a.txt");
  EXPECT_EQ(numbered_name("a.txt", 1), "a (1).txt");
  EXPECT_EQ(numbered_name("archive.tar.gz", 2), "archive.tar (2).gz");
  EXPECT_EQ(numbered_name("README", 3), "README (3)");
  EXPECT_EQ(numbered_name(".bashrc", 1), ".bashrc (1)");
  EXPECT_EQ(numbered_name("x", 9999), "x (9999)");
}

TEST(TransferNames, WireNameFromPath) {
  EXPECT_EQ(wire_file_name("dir/sub/report.pdf"), "report.pdf");
  EXPECT_EQ(wire_file_name("report.pdf"), "report.pdf");
  EXPECT_EQ(wire_file_name(path_from_utf8("d/\xC3\xA9t\xC3\xA9.txt")), "\xC3\xA9t\xC3\xA9.txt");
  EXPECT_FALSE(wire_file_name(""));
  EXPECT_FALSE(wire_file_name("dir/"));
  EXPECT_FALSE(wire_file_name(".."));
#ifndef _WIN32
  EXPECT_EQ(wire_file_name("a\\b"), "a_b");          // a valid POSIX name
  EXPECT_EQ(wire_file_name("a\nb"), "a_b");
  EXPECT_FALSE(wire_file_name("bad\xFF" "name"));     // not UTF-8
#endif
  const auto long_name = wire_file_name(std::string(300, 'z'));
  ASSERT_TRUE(long_name);
  EXPECT_EQ(long_name->size(), kMaxFileName);
}

TEST(TransferNames, Utf8PathRoundTrip) {
  const std::string s = "\xC3\xA9t\xC3\xA9 \xF0\x9F\x93\x84.txt";
  EXPECT_EQ(path_to_utf8(path_from_utf8(s)), s);
}

}  // namespace
}  // namespace twolink::transfer
