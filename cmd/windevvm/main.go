// Command windevvm runs dev projects in isolated Hyper-V VMs.
package main

import (
	"fmt"
	"os"
)

// version is set at release build time with -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

const usage = `windevvm: isolated dev VMs for Windows

Usage:
  windevvm                 open a shell in this project's VM (creating and starting it)
  windevvm shell [NAME] [-- CMD...]
  windevvm up              create/start this project's VM without opening a shell
  windevvm stop [NAME]     shut a VM down
  windevvm rm [NAME] [-y]  delete a VM and its disk
  windevvm ls              list VMs, their caps and the host budget
  windevvm top [--once]    live CPU, memory, disk and network per VM, against caps and budget
  windevvm pull            fetch the VM clone's branches into windevvm/<branch> (nothing is checked out)
  windevvm ports [add [HOST:]GUEST | rm HOST | auto | manual | reset]   localhost port forwards (auto by default)
  windevvm code [-y]       open the project in VS Code (Remote-SSH)

  windevvm setup           one-time host setup (asks for administrator rights)
  windevvm image build     build the base image (Ubuntu + toolchains + coding agents)
  windevvm image ls        base images, and the VMs on each
  windevvm image prune [-y] delete unused base images, build leftovers and the download cache

  windevvm secret set NAME [--preset P | --hosts h1,h2] [--in header,url,body] [--from-env VAR]
  windevvm secret ls
  windevvm secret rm NAME [-f]
  windevvm secret use NAME... / unuse NAME... [--global]   expose a secret to this project's VM (or every VM) as a placeholder

  windevvm agent           coding agents: login state and imported settings
  windevvm agent login claude|codex    store a Claude setup-token or OpenAI API key for every VM
  windevvm agent logout claude|codex [-y]
  windevvm agent import claude|codex [--keep-hooks] [-y]   copy host settings, pushed into VMs on up
  windevvm agent save claude|codex [--vm NAME] [-y]        copy a VM's settings back, after a diff

  windevvm network         show this VM's network policy
  windevvm network none|allowlist|internet|reset
  windevvm network allow|deny|rm RULE... [--global]
  windevvm network log [-n N] [-f] [--all] [--blocked]
  windevvm network presets list the rule presets (@npm, @github, ...) and their hosts
  windevvm doctor          check this VM's network lockdown from the inside
  windevvm daemon [status|stop|restart]   the background proxy (starts automatically)

  windevvm ca init         create the local CA (if missing) and print its path
  windevvm dev-proxy       run the injecting proxy on this machine, for trying it out
  windevvm version         print the windevvm version

NAME defaults to the VM of the project containing the current folder.
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"shell"}
	}
	var err error
	switch args[0] {
	case "shell":
		err = cmdShell(args[1:])
	case "up":
		err = cmdUp(args[1:], false)
	case "stop":
		err = cmdStop(args[1:])
	case "rm":
		err = cmdRm(args[1:])
	case "ls", "list":
		err = cmdLs(args[1:])
	case "setup":
		err = cmdSetup(args[1:])
	case "image":
		err = cmdImage(args[1:])
	case "secret":
		err = cmdSecret(args[1:])
	case "agent", "agents":
		err = cmdAgent(args[1:])
	case "network", "net":
		err = cmdNetwork(args[1:])
	case "pull":
		err = cmdPull(args[1:])
	case "ports":
		err = cmdPorts(args[1:])
	case "code":
		err = cmdCode(args[1:])
	case "top":
		err = cmdTop(args[1:])
	case "doctor":
		err = cmdDoctor(args[1:])
	case "daemon":
		err = cmdDaemon(args[1:])
	case "ca":
		err = cmdCA(args[1:])
	case "dev-proxy":
		err = cmdDevProxy(args[1:])
	case "version", "--version", "-v":
		fmt.Println("windevvm", version)
		return
	case "help", "-h", "--help":
		fmt.Print(usage)
		return
	default:
		err = fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "windevvm:", err)
		os.Exit(1)
	}
}
