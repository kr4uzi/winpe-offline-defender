#pragma once

#include "task.h"

namespace defender_offline {
	class WinPE
	{
	public:
		// wpeinit: brings up plug and play (storage controllers) and the network
		task<void> Init();
		task<void> Reboot();
	};
}
