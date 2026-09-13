using ForenSight.Modules.Linux;
using Xunit;

namespace ForenSight.Tests.Functional;

// D5: 144 of 281 processes on a real Ubuntu host were kernel threads; the test is the kernel's taxonomy, not names.
public class LinuxKernelThreadTests
{
    [Theory]
    [InlineData("2", 0, null, null)]      // kthreadd itself
    [InlineData("148", 2, null, null)]    // a kworker
    public void A_kthreadd_child_with_no_binary_is_a_kernel_thread(string pid, int ppid, string? exe, string? cmdline) =>
        Assert.True(LinuxLiveIocCollector.IsKernelThread(pid, ppid, exe, cmdline));

    [Theory]
    [InlineData("1", 0, "/usr/lib/systemd/systemd", "/sbin/init")]   // pid 1 is not kthreadd
    [InlineData("900", 1, "/usr/sbin/sshd", "sshd -D")]              // ordinary daemon
    [InlineData("901", 2, "/tmp/.x/implant", null)]                  // ppid 2 but a real binary: KEPT
    [InlineData("902", 2, null, "python3 payload.py")]              // ppid 2 but a command line: KEPT
    [InlineData("903", 1, null, null)]                               // unreadable exe, not a kthreadd child: KEPT
    public void Anything_that_runs_a_user_space_binary_or_is_not_a_kthreadd_child_is_kept(string pid, int ppid, string? exe, string? cmdline) =>
        Assert.False(LinuxLiveIocCollector.IsKernelThread(pid, ppid, exe, cmdline));
}
