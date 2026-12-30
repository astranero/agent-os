class AgentOs < Formula
  include Language::Python::Virtualenv

  desc "Multi-harness AI agent governance, airlock sandbox & SLSA v1.2 CLI"
  homepage "https://github.com/astranero/agent-os"
  url "https://github.com/astranero/agent-os/archive/refs/tags/v0.5.0.tar.gz"
  sha256 "REPLACE_WITH_RELEASE_TARBALL_SHA256"
  license "MIT"
  head "https://github.com/astranero/agent-os.git", branch: "main"

  depends_on "python@3.12"

  resource "PyYAML" do
    url "https://files.pythonhosted.org/packages/source/P/PyYAML/pyyaml-6.0.3.tar.gz"
    sha256 "d76623373421df22fb4cf8817020cbb7ef15c725b9d5e45f17e189bfc384190f"
  end

  def install
    virtualenv_install_with_resources
  end

  test do
    output = shell_output("#{bin}/agent-os --version")
    assert_match "agent-os", output
  end
end
