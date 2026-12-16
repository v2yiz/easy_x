#!/usr/bin/env bash
# Minimal bootstrap: verify the host, sync the easy_x source and install the launcher.
set -euo pipefail

repo_url="${EASY_X_REPO:-https://github.com/v2yiz/easy_x.git}"
ref="${EASY_X_REF:-main}"
install_dir="${EASY_X_INSTALL_DIR:-/usr/local/lib/easy_x}"
bin_path="${EASY_X_BIN_PATH:-/usr/local/bin/easy_x}"
forward_args=()

usage() {
  cat <<'USAGE'
用法：bootstrap.sh [选项] [easy_x 子命令及参数...]
      bootstrap.sh [选项] [-- <easy_x 参数>...]

选项：
  -h, --help             显示本帮助并退出（无需 root）
  --repo <url>           源码仓库地址（默认 $EASY_X_REPO 或 https://github.com/v2yiz/easy_x.git）
  --ref <ref>            分支或标签（默认 $EASY_X_REF 或 main）
  --install-dir <dir>    安装目录（默认 $EASY_X_INSTALL_DIR 或 /usr/local/lib/easy_x）
  --bin-path <path>      启动脚本路径（默认 $EASY_X_BIN_PATH 或 /usr/local/bin/easy_x）
  --                     后续参数透传给 easy_x

仅支持 Debian 12/13 与 Ubuntu 22.04/24.04/26.04，需要 Python 3.10 及以上。
USAGE
}

die() {
  printf '错误：%s\n' "$1" >&2
  exit "${2:-1}"
}

apt_install() {
  command -v apt-get >/dev/null 2>&1 || die "缺少 $* 且没有 apt-get 可用" 1
  apt-get update -y
  apt-get install -y --no-install-recommends "$@"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --repo)
      [ "$#" -ge 2 ] || die "--repo 需要一个参数" 2
      case "$2" in
        -*) die "--repo 不能以 - 开头" 2 ;;
      esac
      repo_url="$2"
      shift 2
      ;;
    --ref)
      [ "$#" -ge 2 ] || die "--ref 需要一个参数" 2
      case "$2" in
        -*) die "--ref 不能以 - 开头" 2 ;;
      esac
      ref="$2"
      shift 2
      ;;
    --install-dir)
      [ "$#" -ge 2 ] || die "--install-dir 需要一个参数" 2
      case "$2" in
        -*) die "--install-dir 不能以 - 开头" 2 ;;
      esac
      install_dir="$2"
      shift 2
      ;;
    --bin-path)
      [ "$#" -ge 2 ] || die "--bin-path 需要一个参数" 2
      case "$2" in
        -*) die "--bin-path 不能以 - 开头" 2 ;;
      esac
      bin_path="$2"
      shift 2
      ;;
    --)
      shift
      forward_args=("$@")
      break
      ;;
    -*)
      die "未知参数：$1" 2
      ;;
    *)
      forward_args=("$@")
      break
      ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "需要 root 权限，请使用 sudo 运行 bootstrap.sh" 3

[ -r /etc/os-release ] || die "无法读取 /etc/os-release，仅支持受支持的 Debian/Ubuntu" 1
os_id=""
os_version=""
while IFS='=' read -r key value; do
  value="${value%\"}"
  value="${value#\"}"
  value="${value%\'}"
  value="${value#\'}"
  case "$key" in
    ID) os_id="$value" ;;
    VERSION_ID) os_version="$value" ;;
  esac
done < /etc/os-release

case "$os_id" in
  debian)
    case "$os_version" in
      12|13) : ;;
      *) die "不支持 Debian $os_version，仅支持 12/13" 1 ;;
    esac
    ;;
  ubuntu)
    case "$os_version" in
      22.04|24.04|26.04) : ;;
      *) die "不支持 Ubuntu $os_version，仅支持 22.04/24.04/26.04" 1 ;;
    esac
    ;;
  *)
    die "不支持的系统：${os_id:-未知}，仅支持 Debian 12/13 与 Ubuntu 22.04/24.04/26.04" 1
    ;;
esac

command -v python3 >/dev/null 2>&1 || apt_install python3
command -v git >/dev/null 2>&1 || apt_install git ca-certificates
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' \
  || die "需要 Python 3.10 及以上，当前为 $(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')" 1

case "$install_dir" in
  /) die "--install-dir 不能是 /" 2 ;;
esac
[[ "$install_dir" =~ ^/[A-Za-z0-9._/-]+$ ]] \
  || die "--install-dir 必须是绝对路径，且只能包含字母、数字、点、下划线、斜线与连字符" 2
[[ "$bin_path" =~ ^/[A-Za-z0-9._/-]+$ ]] \
  || die "--bin-path 必须是绝对路径，且只能包含字母、数字、点、下划线、斜线与连字符" 2
case "$install_dir" in
  *..*) die "--install-dir 不能包含 .." 2 ;;
esac
case "$bin_path" in
  *..*) die "--bin-path 不能包含 .." 2 ;;
esac

if [ -d "$install_dir" ] && [ -n "$(ls -A "$install_dir" 2>/dev/null)" ]; then
  if [ ! -d "$install_dir/.git" ]; then
    die "$install_dir 非空且不是 git 仓库，请先手工清理" 2
  fi
  # 指向既有 checkout 时不能直接换掉：未提交改动会随备份一起被删。
  existing_origin="$(git -C "$install_dir" config --get remote.origin.url 2>/dev/null || true)"
  [ "$existing_origin" = "$repo_url" ] \
    || die "$install_dir 来自 ${existing_origin:-未知仓库}，与 $repo_url 不一致，拒绝覆盖" 2
  [ -z "$(git -C "$install_dir" status --porcelain 2>/dev/null)" ] \
    || die "$install_dir 有未提交改动，拒绝覆盖；请先提交或改用 --install-dir" 2
fi

parent_dir="$(dirname "$install_dir")"
mkdir -p "$parent_dir"
stage_dir="$(mktemp -d "$parent_dir/.easy_x-stage.XXXXXX")"
backup_dir="$parent_dir/.easy_x-backup.$$"
cleanup_stage() {
  # 原子替换窗口被信号打断时把备份目录换回原位，避免 /usr/local/lib/easy_x 消失。
  if [ -n "${backup_dir:-}" ] && [ -e "$backup_dir" ]; then
    if [ ! -e "$install_dir" ]; then
      mv "$backup_dir" "$install_dir" || true
    else
      rm -rf "$backup_dir"
    fi
  fi
  # 反写判断：变量已清空时必须返回 0，否则 set -e 会在 EXIT trap 里中止并让脚本以 1 退出。
  [ -z "${stage_dir:-}" ] || rm -rf "$stage_dir"
}
trap cleanup_stage EXIT
# 部分非交互 Shell 收到信号会直接终止而不先走 EXIT trap：显式 exit 确保清理/恢复执行。
trap 'exit 130' INT
trap 'exit 143' TERM

git clone --depth 1 --branch "$ref" -- "$repo_url" "$stage_dir"
if [ -e "$install_dir" ]; then
  mv "$install_dir" "$backup_dir"
  if ! mv "$stage_dir" "$install_dir"; then
    mv "$backup_dir" "$install_dir"
    backup_dir=""
    die "更新 $install_dir 失败，已恢复原目录" 1
  fi
  stage_dir=""
else
  mv "$stage_dir" "$install_dir"
  stage_dir=""
fi

# shellcheck disable=SC2016 # ${PYTHONPATH} 必须在启动脚本运行时展开。
launcher_paths="export PYTHONPATH=$(printf '%q' "$install_dir/src")"'${PYTHONPATH:+:$PYTHONPATH}'
launcher_install_dir="export EASY_X_INSTALL_DIR=$(printf '%q' "$install_dir")"
launcher_bin_path="export EASY_X_BIN_PATH=$(printf '%q' "$bin_path")"
mkdir -p "$(dirname "$bin_path")"
temporary_bin="$(mktemp "$(dirname "$bin_path")/.easy_x-launcher.XXXXXX")"
cleanup_bin() {
  # 同上：清空后也要返回 0。
  [ -z "${temporary_bin:-}" ] || rm -f "$temporary_bin"
}
trap 'cleanup_bin; cleanup_stage' EXIT
printf '%s\n' \
  '#!/usr/bin/env bash' \
  'set -euo pipefail' \
  "$launcher_paths" \
  "$launcher_install_dir" \
  "$launcher_bin_path" \
  'exec python3 -m easy_x "$@"' > "$temporary_bin"
chmod 0755 "$temporary_bin"
if ! mv -f "$temporary_bin" "$bin_path"; then
  # 启动器没写成时把原安装目录换回去，不留下半更新状态。
  if [ -d "$backup_dir" ]; then
    rm -rf "$install_dir"
    mv "$backup_dir" "$install_dir"
    backup_dir=""
  fi
  die "写入 $bin_path 失败，已恢复原安装目录" 1
fi
temporary_bin=""
if [ -d "$backup_dir" ]; then
  rm -rf "$backup_dir"
  backup_dir=""
fi

if [ "${#forward_args[@]}" -gt 0 ]; then
  exec "$bin_path" "${forward_args[@]}"
fi

printf '已安装 easy_x 到 %s\n启动脚本：%s\n运行 %s --help 查看可用命令\n' \
  "$install_dir" "$bin_path" "$bin_path"
