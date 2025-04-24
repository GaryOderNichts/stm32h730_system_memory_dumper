# STM32H730 Secure System Memory Dumper

This dumps the secure area of the STM32H730 system memory (mapped at `0x1FF00000`) over the UART interface. This area is usually inaccessible.  

[Technical Writeup](https://garyodernichts.blogspot.com/2025/11/privileged-arbitrary-code-execution-on.html)  
[Security Advisory](https://www.st.com/resource/en/security_advisory/sa0053-arbitrary-code-execution-with-privilege-on-stm32h73xxx-and-stm32h7bxxx-microcontrollers-stmicroelectronics.pdf)  

## Usage
- Build the project by running `make`.
- Flash the project to an STM32H730 board with RDP disabled (RDP level 0).
- If security is disabled, the dumper will automatically enable security and boot the payload.
- If security is enabled, the dumper will disable security and wait for a system reset.  
  This is to avoid immediately triggering the dumper payload again.
- The dumper payload now dumps the secure area over UART. After it is done the chip needs to be power cycled.
