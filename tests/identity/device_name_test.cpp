#include "twolink/identity/device_name.hpp"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <string>

#include "twolink/identity/keystore.hpp"

namespace fs = std::filesystem;
using namespace twolink::identity;

namespace {

class DeviceNameTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const auto r = SecretKey::random();
    std::string tag;
    for (std::size_t i = 0; i < 6; ++i) tag += static_cast<char>('a' + r.bytes()[i] % 26);
    root_ = fs::temp_directory_path() / ("2link-name-test-" + tag);
    fs::remove_all(root_);
    fs::create_directories(root_);
    file_ = root_ / "data" / "device-name";
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(root_, ec);
  }

  fs::path root_;
  fs::path file_;
};

TEST_F(DeviceNameTest, MissingFile) {
  std::string name = "unchanged";
  EXPECT_EQ(load_device_name(file_, name), DeviceNameStatus::kNotFound);
  EXPECT_EQ(name, "unchanged");
}

TEST_F(DeviceNameTest, SaveThenLoad) {
  ASSERT_EQ(save_device_name(file_, "office-pc"), DeviceNameStatus::kOk);
  std::string name;
  ASSERT_EQ(load_device_name(file_, name), DeviceNameStatus::kOk);
  EXPECT_EQ(name, "office-pc");

  ASSERT_EQ(save_device_name(file_, "bureau \xC3\xA9t\xC3\xA9"), DeviceNameStatus::kOk);  // replaces
  ASSERT_EQ(load_device_name(file_, name), DeviceNameStatus::kOk);
  EXPECT_EQ(name, "bureau \xC3\xA9t\xC3\xA9");
}

TEST_F(DeviceNameTest, InvalidNamesAreNotSaved) {
  EXPECT_EQ(save_device_name(file_, ""), DeviceNameStatus::kInvalid);
  EXPECT_EQ(save_device_name(file_, std::string(65, 'a')), DeviceNameStatus::kInvalid);
  EXPECT_EQ(save_device_name(file_, "bad \xFF"), DeviceNameStatus::kInvalid);
  EXPECT_FALSE(fs::exists(file_));
  EXPECT_EQ(save_device_name(file_, std::string(64, 'a')), DeviceNameStatus::kOk);
}

TEST_F(DeviceNameTest, CorruptFileIsRejected) {
  ASSERT_EQ(save_device_name(file_, "ok"), DeviceNameStatus::kOk);
  {
    std::ofstream f(file_, std::ios::binary | std::ios::trunc);
    f << "bad \xFF";
  }
  std::string name = "unchanged";
  EXPECT_EQ(load_device_name(file_, name), DeviceNameStatus::kInvalid);
  EXPECT_EQ(name, "unchanged");
  {
    std::ofstream f(file_, std::ios::binary | std::ios::trunc);
    f << std::string(65, 'a');
  }
  EXPECT_EQ(load_device_name(file_, name), DeviceNameStatus::kInvalid);
}

}  // namespace
