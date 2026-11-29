<img width="1600" height="1200" alt="image" src="https://github.com/user-attachments/assets/808cbb27-264e-4b56-b62e-78f4ae19a149" />

A collection of basic **Windows process injection techniques** learned from the **CPIA course**, implemented in **C++** using the Windows API (`WinAPI`).

This repo contains raw, straightforward code written for educational purposes so beginners can understand the core concepts easily. Don't expect production-level coding—this is strictly for learning.

> **Disclaimer:** For educational purposes and authorized security research only.
>
> ## Usage

1. Compile any `.cpp` file on **Windows (x64)** using Visual Studio (MSVC) or `cl.exe`.
2. Open a target process (e.g., `notepad.exe`) and note its **PID**.
3. Run the executable:
   ```cmd
   injection.exe <PID>
   ```

## Credits
* Based on lessons from the **CPIA** course.
