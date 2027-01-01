use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use vkey_core::VaultItemKind;

#[derive(Debug, Parser)]
#[command(
    name = "vkey-cli",
    version = vkey_core::APP_VERSION,
    about = "VKey Bitwarden & SSH Agent 命令行客户端",
    propagate_version = true
)]
pub struct Cli {
    /// 以 JSON 格式输出到标准输出（便于脚本解析）
    #[arg(long, global = true)]
    pub json: bool,

    /// 静默模式，减少非必要提示输出
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// 覆盖 vkey 主程序路径（默认仅使用同目录下的 vkey.exe / vkey）
    #[arg(long, global = true, env = "VKEY_BIN")]
    pub vkey_bin: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 查看 vkey-daemon 状态、解锁状态、SSH Agent 管道与同步信息
    Status,

    /// 后台启动 vkey-daemon（若已在运行则直接返回）
    Start(StartArgs),

    /// 优雅停止正在运行的 vkey-daemon
    Stop,

    /// 启动后台服务（如未运行）并打开或聚焦 VKey 图形界面窗口
    Ui,

    /// 登录 Bitwarden / Vaultwarden 账号并解锁保险库
    Login(LoginArgs),

    /// 解锁已配置的保险库（主密码或 Windows Hello）
    Unlock(UnlockArgs),

    /// 立即锁定保险库并清零内存中的敏感数据
    Lock,

    /// 立即从服务器同步保险库数据
    Sync,

    /// 登出当前账号并清除本地缓存与 DPAPI 凭据
    Logout(LogoutArgs),

    /// 列出已加载到 SSH Agent 的密钥
    Keys(KeysArgs),

    /// 列出保险库条目摘要（不输出明文密钥/密码）
    #[command(alias = "ls")]
    List(ListArgs),

    /// 按关键字搜索保险库条目
    Search(SearchArgs),

    /// 获取单个保险库条目详情或提取指定字段
    Get(GetArgs),

    /// 计算并输出指定条目的当前 TOTP 动态验证码
    Totp(TotpArgs),
}

#[derive(Debug, Args)]
pub struct StartArgs {
    /// 等待 Daemon 控制管道就绪的最长秒数（1..=300）
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=300))]
    pub timeout: u64,
}

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Bitwarden / Vaultwarden 服务器地址（省略时使用当前配置或默认官方地址）
    #[arg(long, short = 's')]
    pub server: Option<String>,

    /// 登录邮箱（省略时使用当前配置或交互提示输入；与 --password-stdin 同用且无配置时必填）
    #[arg(long, short = 'e')]
    pub email: Option<String>,

    /// 两步验证（TOTP）验证码（不推荐在共享终端使用，可省略后按无回显提示输入）
    #[arg(long)]
    pub totp: Option<String>,

    /// 从标准输入读取主密码（适用于脚本管道，避免明文出现在命令行历史中）
    #[arg(long)]
    pub password_stdin: bool,

    /// 若 Daemon 未运行，不自动启动
    #[arg(long)]
    pub no_autostart: bool,
}

#[derive(Debug, Args)]
pub struct UnlockArgs {
    /// 使用 Windows Hello 生物识别/PIN 解锁
    #[arg(long, conflicts_with_all = ["password_stdin", "totp"])]
    pub hello: bool,

    /// 两步验证（TOTP）验证码（可省略后按无回显提示输入）
    #[arg(long)]
    pub totp: Option<String>,

    /// 从标准输入读取主密码
    #[arg(long)]
    pub password_stdin: bool,

    /// 若 Daemon 未运行，不自动启动
    #[arg(long)]
    pub no_autostart: bool,
}

#[derive(Debug, Args)]
pub struct LogoutArgs {
    /// 跳过交互确认直接登出
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct KeysArgs {
    /// 仅输出原始 OpenSSH 公钥（每行一个，与 --json 互斥）
    #[arg(long, short = 'p', conflicts_with = "json")]
    pub public: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ItemKindArg {
    Login,
    Note,
    Card,
    Identity,
    Ssh,
}

impl From<ItemKindArg> for VaultItemKind {
    fn from(value: ItemKindArg) -> Self {
        match value {
            ItemKindArg::Login => VaultItemKind::Login,
            ItemKindArg::Note => VaultItemKind::SecureNote,
            ItemKindArg::Card => VaultItemKind::Card,
            ItemKindArg::Identity => VaultItemKind::Identity,
            ItemKindArg::Ssh => VaultItemKind::SshKey,
        }
    }
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// 按条目类型过滤
    #[arg(long, short = 'k', value_enum)]
    pub kind: Option<ItemKindArg>,

    /// 按文件夹名称或 ID 过滤
    #[arg(long, short = 'f')]
    pub folder: Option<String>,

    /// 仅显示收藏条目
    #[arg(long)]
    pub favorites: bool,
}

#[derive(Debug, Args)]
pub struct SearchArgs {
    /// 搜索关键字（不区分大小写，匹配名称、副标题与文件夹）
    pub query: String,

    /// 按条目类型过滤
    #[arg(long, short = 'k', value_enum)]
    pub kind: Option<ItemKindArg>,

    /// 按文件夹名称或 ID 过滤
    #[arg(long, short = 'f')]
    pub folder: Option<String>,

    /// 仅显示收藏条目
    #[arg(long)]
    pub favorites: bool,
}

#[derive(Debug, Args)]
pub struct GetArgs {
    /// 条目 ID 或精确名称（名称匹配不区分大小写）
    pub target: String,

    /// 仅提取并输出指定字段的原始值（如 username/password/totp/uri/notes/ssh_public_key）
    #[arg(long, short = 'f')]
    pub field: Option<String>,

    /// 显示明文密码、TOTP、卡号、CVV 与笔记（人类输出与 --json 均默认脱敏）
    #[arg(long)]
    pub reveal: bool,
}

#[derive(Debug, Args)]
pub struct TotpArgs {
    /// 条目 ID 或精确名称（名称匹配不区分大小写）
    pub target: String,

    /// 仅输出无空格的纯数字验证码（便于脚本消费，与 --json 互斥）
    #[arg(long, conflicts_with = "json")]
    pub raw: bool,
}
