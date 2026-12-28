class AgentOs < Formula
  include Language::Python::Virtualenv

  desc "Local-first multi-harness AI agent governance, airlock sandbox & SLSA v1.2 receipt CLI"
  homepage "https://github.com/astranero/agent-os"
  url "https://github.com/astranero/agent-os/archive/refs/tags/v0.4.0.tar.gz"
  sha256 "REPLACE_WITH_RELEASE_TARBALL_SHA256"
  license "MIT"
  head "https://github.com/astranero/agent-os.git", branch: "main"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    output = shell_output("#{bin}/agent-os --version")
    assert_match "agent-os", output
  end
end
