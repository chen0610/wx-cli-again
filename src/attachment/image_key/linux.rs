use anyhow::{bail, Result};

use super::{ImageKeyMaterial, ImageKeyProvider};

pub struct LinuxImageKeyProvider;

impl ImageKeyProvider for LinuxImageKeyProvider {
    fn get_key(&self, _wxid: &str) -> Result<ImageKeyMaterial> {
        bail!("Linux V2 图片 key 当前未实现（图片解码配置缺失）；legacy XOR / V1 图片仍可正常解码，V2 图片需等待 Linux key 提取支持")
    }
}
