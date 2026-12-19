// Spec v0.2 §3.3.6 receiving files and reading sources (threat model F2, F4, F8).

#include "twolink/transfer/file_io.hpp"

#include <fstream>
#include <random>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "twolink/transfer/names.hpp"

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;

namespace twolink::transfer {
namespace {

class FileIoTest : public ::testing::Test {
 protected:
  void SetUp() override {
    std::random_device rd;
    std::string tag;
    for (int i = 0; i < 8; ++i) tag += static_cast<char>('a' + rd() % 26);
    dir_ = fs::temp_directory_path() / ("2link-fileio-" + tag);
    fs::remove_all(dir_);
    ASSERT_EQ(ensure_download_dir(dir_), FileError::kOk);
    id_.fill(0x5C);
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(dir_, ec);
  }

  static std::vector<std::uint8_t> read(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
  }
  static void write(const fs::path& p, const std::vector<std::uint8_t>& data) {
    std::ofstream out(p, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }
  std::size_t entries() const {
    return static_cast<std::size_t>(std::distance(fs::directory_iterator(dir_), {}));
  }

  fs::path dir_;
  TransferId id_{};
};

std::vector<std::uint8_t> pattern(std::size_t n) {
  std::vector<std::uint8_t> v(n);
  for (std::size_t k = 0; k < n; ++k) v[k] = static_cast<std::uint8_t>(k % 251);
  return v;
}

TEST_F(FileIoTest, TempFileName) {
  EXPECT_EQ(temp_file_name(id_), ".2link-5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c.part");
}

TEST_F(FileIoTest, WritesOutOfOrderAndFinishes) {
  const auto data = pattern(3 * 100'000 + 7);
  FileError e = FileError::kIoError;
  auto f = IncomingFile::create(dir_, id_, e);
  ASSERT_TRUE(f);
  ASSERT_EQ(e, FileError::kOk);
  EXPECT_TRUE(fs::exists(f->temp_path()));
  EXPECT_EQ(f->temp_path().parent_path(), dir_);
  // Second chunk first, as the receiver may request in any order.
  ASSERT_EQ(f->write_at(100'000, {data.data() + 100'000, data.size() - 100'000}), FileError::kOk);
  ASSERT_EQ(f->write_at(0, {data.data(), 100'000}), FileError::kOk);
  fs::path final_path;
  ASSERT_EQ(f->finish("report.bin", final_path), FileError::kOk);
  EXPECT_EQ(final_path, dir_ / "report.bin");
  EXPECT_EQ(read(final_path), data);
  EXPECT_EQ(entries(), 1u);  // temp file gone
}

TEST_F(FileIoTest, EmptyFile) {
  FileError e{};
  auto f = IncomingFile::create(dir_, id_, e);
  ASSERT_TRUE(f);
  fs::path final_path;
  ASSERT_EQ(f->finish("empty", final_path), FileError::kOk);
  EXPECT_EQ(fs::file_size(final_path), 0u);
}

TEST_F(FileIoTest, F2_NeverOverwrites) {
  write(dir_ / "a.txt", {1, 2, 3});
  write(dir_ / "a (1).txt", {4});
  FileError e{};
  auto f = IncomingFile::create(dir_, id_, e);
  ASSERT_TRUE(f);
  ASSERT_EQ(f->write_at(0, std::vector<std::uint8_t>{9}), FileError::kOk);
  fs::path final_path;
  ASSERT_EQ(f->finish("a.txt", final_path), FileError::kOk);
  EXPECT_EQ(final_path, dir_ / "a (2).txt");
  EXPECT_EQ(read(dir_ / "a.txt"), (std::vector<std::uint8_t>{1, 2, 3}));
  EXPECT_EQ(read(dir_ / "a (1).txt"), (std::vector<std::uint8_t>{4}));
  EXPECT_EQ(read(final_path), (std::vector<std::uint8_t>{9}));
}

TEST_F(FileIoTest, F2_ExistingDirectoryIsNotReplaced) {
  fs::create_directory(dir_ / "x");
  FileError e{};
  auto f = IncomingFile::create(dir_, id_, e);
  ASSERT_TRUE(f);
  fs::path final_path;
  ASSERT_EQ(f->finish("x", final_path), FileError::kOk);
  EXPECT_EQ(final_path, dir_ / "x (1)");
  EXPECT_TRUE(fs::is_directory(dir_ / "x"));
}

TEST_F(FileIoTest, F7_DiscardDeletesTheTempFile) {
  {
    FileError e{};
    auto f = IncomingFile::create(dir_, id_, e);
    ASSERT_TRUE(f);
    ASSERT_EQ(f->write_at(0, pattern(1000)), FileError::kOk);
    f->discard();
    EXPECT_EQ(entries(), 0u);
    f->discard();  // idempotent
  }
  {
    FileError e{};
    auto f = IncomingFile::create(dir_, id_, e);
    ASSERT_TRUE(f);
  }  // destructor discards
  EXPECT_EQ(entries(), 0u);
}

TEST_F(FileIoTest, TempFileIsCreatedExclusively) {
  write(dir_ / temp_file_name(id_), {7});
  FileError e{};
  EXPECT_FALSE(IncomingFile::create(dir_, id_, e));
  EXPECT_EQ(e, FileError::kIoError);
  EXPECT_EQ(read(dir_ / temp_file_name(id_)), (std::vector<std::uint8_t>{7}));
}

TEST_F(FileIoTest, MovedFromObjectIsInert) {
  FileError e{};
  auto f = IncomingFile::create(dir_, id_, e);
  ASSERT_TRUE(f);
  IncomingFile g = std::move(*f);
  f.reset();  // destroying the moved-from object must not delete g's file
  EXPECT_EQ(entries(), 1u);
  fs::path final_path;
  EXPECT_EQ(g.finish("m", final_path), FileError::kOk);
}

#ifndef _WIN32
TEST_F(FileIoTest, F8_PermissionsAreNeverExecutable) {
  FileError e{};
  auto f = IncomingFile::create(dir_, id_, e);
  ASSERT_TRUE(f);
  struct stat st {};
  ASSERT_EQ(::stat(f->temp_path().c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);  // owner-only while incomplete
  ASSERT_EQ(f->write_at(0, std::vector<std::uint8_t>{'#', '!'}), FileError::kOk);
  fs::path final_path;
  ASSERT_EQ(f->finish("run.sh", final_path), FileError::kOk);
  ASSERT_EQ(::stat(final_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0111, 0u);
  const mode_t mask = ::umask(022);
  ::umask(mask);
  EXPECT_EQ(st.st_mode & 0777, 0666u & ~mask);
}
#else
TEST_F(FileIoTest, F8_MarkOfTheWeb) {
  FileError e{};
  auto f = IncomingFile::create(dir_, id_, e);
  ASSERT_TRUE(f);
  fs::path final_path;
  ASSERT_EQ(f->finish("setup.exe", final_path), FileError::kOk);
  std::ifstream zone(final_path.wstring() + L":Zone.Identifier");
  std::string text((std::istreambuf_iterator<char>(zone)), {});
  EXPECT_NE(text.find("ZoneId=3"), std::string::npos) << text;
}
#endif

TEST_F(FileIoTest, F4_FreeSpace) {
  EXPECT_TRUE(fits_free_space(dir_, 1));
  EXPECT_FALSE(fits_free_space(dir_, UINT64_MAX));
  EXPECT_FALSE(fits_free_space(dir_ / "missing" / "deeper", 1));
}

TEST_F(FileIoTest, SourceReadsAndHashes) {
  const auto data = pattern(2 * kChunkSize + 11);
  write(dir_ / "src.bin", data);
  FileError e{};
  auto s = SourceFile::open(dir_ / "src.bin", e);
  ASSERT_TRUE(s);
  EXPECT_EQ(s->size(), data.size());
  std::vector<std::uint8_t> buf(11);
  ASSERT_EQ(s->read_at(2 * kChunkSize, buf), FileError::kOk);
  EXPECT_TRUE(std::equal(buf.begin(), buf.end(), data.end() - 11));
  // Reading past the end is an error, not a short read.
  EXPECT_EQ(s->read_at(2 * kChunkSize + 1, buf), FileError::kIoError);

  const auto h = hash_file(*s, e);
  ASSERT_TRUE(h);
  ASSERT_EQ(h->leaves.size(), 3u);
  EXPECT_EQ(h->leaves[2], leaf_hash({data.data() + 2 * kChunkSize, 11}));
  std::vector<Hash> expected;
  for (std::size_t i = 0; i < 3; ++i) {
    expected.push_back(leaf_hash({data.data() + i * kChunkSize, chunk_length(data.size(), i)}));
  }
  EXPECT_EQ(h->root, merkle_root(expected));
}

TEST_F(FileIoTest, SourceErrors) {
  FileError e{};
  EXPECT_FALSE(SourceFile::open(dir_ / "missing", e));
  EXPECT_EQ(e, FileError::kNotFound);
  EXPECT_FALSE(SourceFile::open(dir_, e));
  EXPECT_EQ(e, FileError::kNotRegular);
#ifndef _WIN32
  ASSERT_EQ(::mkfifo((dir_ / "fifo").c_str(), 0600), 0);
  EXPECT_FALSE(SourceFile::open(dir_ / "fifo", e));  // must not block
  EXPECT_EQ(e, FileError::kNotRegular);
#endif
}

TEST_F(FileIoTest, HashFileFailsWhenTheSourceShrinks) {
  write(dir_ / "s.bin", pattern(kChunkSize + 10));
  FileError e{};
  auto s = SourceFile::open(dir_ / "s.bin", e);
  ASSERT_TRUE(s);
  fs::resize_file(dir_ / "s.bin", 5);
  EXPECT_FALSE(hash_file(*s, e));
  EXPECT_EQ(e, FileError::kIoError);
}

TEST_F(FileIoTest, UnicodeFinalName) {
  FileError e{};
  auto f = IncomingFile::create(dir_, id_, e);
  ASSERT_TRUE(f);
  fs::path final_path;
  const std::string name = "\xC3\xA9t\xC3\xA9 \xE6\x96\x87.txt";
  ASSERT_EQ(f->finish(name, final_path), FileError::kOk);
  EXPECT_EQ(path_to_utf8(final_path.filename()), name);
}

// --- resume: reopening and checking a partial file (spec v0.3 §3.3.7, F6) ---------

std::vector<Hash> leaves_of(const std::vector<std::uint8_t>& data) {
  std::vector<Hash> leaves;
  for (std::uint64_t i = 0; i < chunk_count(data.size()); ++i) {
    leaves.push_back(leaf_hash({data.data() + i * kChunkSize, chunk_length(data.size(), i)}));
  }
  return leaves;
}

TEST_F(FileIoTest, ReopenKeepsTheDataAndChecksChunks) {
  const auto data = pattern(3 * kChunkSize + 100);  // 4 chunks, the last one short
  const auto leaves = leaves_of(data);
  {
    FileError err{};
    auto f = IncomingFile::create(dir_, id_, err);
    ASSERT_TRUE(f);
    // Chunks 0 and 2 were received before the interruption.
    ASSERT_EQ(f->write_at(0, {data.data(), kChunkSize}), FileError::kOk);
    ASSERT_EQ(f->write_at(2ull * kChunkSize, {data.data() + 2 * kChunkSize, kChunkSize}),
              FileError::kOk);
    // The program stops: the transfer is interrupted, the file stays. (In the
    // engine the record keeps it; here we stop the destructor deleting it.)
    ASSERT_TRUE(fs::exists(f->temp_path()));
    fs::copy_file(f->temp_path(), dir_ / "keep");
  }
  fs::rename(dir_ / "keep", dir_ / temp_file_name(id_));

  FileError err{};
  auto f = IncomingFile::reopen(dir_, id_, data.size(), err);
  ASSERT_TRUE(f) << to_string(err);
  const auto present = present_chunks(*f, leaves, data.size(), 0, 4, err);
  ASSERT_EQ(err, FileError::kOk);
  EXPECT_EQ(present, (std::vector<bool>{true, false, true, false}));
  EXPECT_EQ(present_chunks(*f, leaves, data.size(), 2, 2, err), (std::vector<bool>{true, false}));

  // Write the rest and finish as usual.
  ASSERT_EQ(f->write_at(kChunkSize, {data.data() + kChunkSize, kChunkSize}), FileError::kOk);
  ASSERT_EQ(f->write_at(3ull * kChunkSize, {data.data() + 3 * kChunkSize, 100}), FileError::kOk);
  EXPECT_EQ(present_chunks(*f, leaves, data.size(), 0, 4, err),
            (std::vector<bool>{true, true, true, true}));
  fs::path final_path;
  ASSERT_EQ(f->finish("out.bin", final_path), FileError::kOk);
  EXPECT_EQ(read(final_path), data);
}

TEST_F(FileIoTest, F6_ModifiedChunkIsNotPresent) {
  auto data = pattern(2 * kChunkSize);
  const auto leaves = leaves_of(data);
  data[kChunkSize + 7] ^= 0xFF;  // someone changed chunk 1 on disk
  write(dir_ / temp_file_name(id_), data);
  FileError err{};
  auto f = IncomingFile::reopen(dir_, id_, data.size(), err);
  ASSERT_TRUE(f);
  EXPECT_EQ(present_chunks(*f, leaves, data.size(), 0, 2, err), (std::vector<bool>{true, false}));
}

TEST_F(FileIoTest, F6_LongerFileIsCutToTheOfferedSize) {
  const auto data = pattern(kChunkSize + 10);
  auto longer = data;
  longer.insert(longer.end(), 5000, 0x41);  // appended junk
  write(dir_ / temp_file_name(id_), longer);
  FileError err{};
  auto f = IncomingFile::reopen(dir_, id_, data.size(), err);
  ASSERT_TRUE(f);
  EXPECT_EQ(fs::file_size(dir_ / temp_file_name(id_)), data.size());
  EXPECT_EQ(present_chunks(*f, leaves_of(data), data.size(), 0, 2, err),
            (std::vector<bool>{true, true}));
}

TEST_F(FileIoTest, ReopenWithoutAFile) {
  FileError err{};
  EXPECT_FALSE(IncomingFile::reopen(dir_, id_, 10, err));
  EXPECT_EQ(err, FileError::kNotFound);
}

TEST_F(FileIoTest, F6_DirectoryInsteadOfAPartialFileIsRefused) {
  fs::create_directory(dir_ / temp_file_name(id_));
  FileError err{};
  EXPECT_FALSE(IncomingFile::reopen(dir_, id_, 10, err));
  EXPECT_NE(err, FileError::kOk);
  EXPECT_TRUE(fs::exists(dir_ / temp_file_name(id_)));  // never deleted through reopen
}

#ifndef _WIN32
TEST_F(FileIoTest, F6_SymlinkIsNotFollowed) {
  const auto target = dir_ / "victim.txt";
  write(target, {1, 2, 3});
  fs::create_symlink(target, dir_ / temp_file_name(id_));
  FileError err{};
  EXPECT_FALSE(IncomingFile::reopen(dir_, id_, 1, err));
  EXPECT_EQ(err, FileError::kNotRegular);
  EXPECT_EQ(read(target), (std::vector<std::uint8_t>{1, 2, 3}));  // untouched, not cut
  EXPECT_TRUE(remove_partial(dir_, id_));
  EXPECT_FALSE(fs::is_symlink(dir_ / temp_file_name(id_)));
  EXPECT_TRUE(fs::exists(target));  // the link went, not its target
}
#endif

TEST_F(FileIoTest, F6_HardLinkIsRefused) {
  const auto other = dir_ / "other.txt";
  write(other, {1, 2, 3, 4});
  std::error_code ec;
  fs::create_hard_link(other, dir_ / temp_file_name(id_), ec);
  if (ec) GTEST_SKIP() << "no hard links here: " << ec.message();
  FileError err{};
  EXPECT_FALSE(IncomingFile::reopen(dir_, id_, 2, err));
  EXPECT_EQ(err, FileError::kNotRegular);
  EXPECT_EQ(read(other), (std::vector<std::uint8_t>{1, 2, 3, 4}));  // not cut to 2 bytes
}

TEST_F(FileIoTest, RemovePartial) {
  write(dir_ / temp_file_name(id_), {1});
  EXPECT_TRUE(remove_partial(dir_, id_));
  EXPECT_FALSE(fs::exists(dir_ / temp_file_name(id_)));
  EXPECT_TRUE(remove_partial(dir_, id_));  // nothing left: still fine
}

}  // namespace
}  // namespace twolink::transfer
