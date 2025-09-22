# Borderlands 4 Savegame Editor

A simple savegame editor for Borderlands 4, written in Python with a modern GUI.

## Features

*   **Load & Save:** Decrypt, edit, and encrypt character (`.sav`) and profile (`profile.sav`) save files.
*   **Drag & Drop:** Easily load files by dragging and dropping them into the application window.
*   **SteamID Detection:** Attempts to automatically detect the SteamID from the file path. If this fails, the user is prompted for input.
*   **Character Editing:**
    *   Change character name.
    *   Adjust level, experience points (XP), money, Eridium, and skill points.
*   **Weapon Editing:**
    *   Display weapons found in the inventory.
    *   Edit basic weapon stats like primary/secondary stat, rarity, and manufacturer.
*   **Unlocks:**
    *   **Cosmetics:** Unlock all skins, heads, ECHO themes, etc., for all classes (requires `profile.sav`).
    *   **Collectibles:** Unlock all in-world collectibles (e.g., Vault Symbols, ECHO Logs, Caches, etc.) (requires character `.sav`).

## Prerequisites

*   Python 3.8+
*   The Python packages listed in the `requirements.txt` file.

## Installation

1.  **Clone or download the repository:**
    ```bash
    git clone https://github.com/your-username/Borderlands4_SaveGame_Editor.git
    cd Borderlands4_SaveGame_Editor
    ```

2.  **(Optional, but recommended) Create a virtual environment:**
    ```bash
    python -m venv .venv
    # Windows
    .venv\Scripts\activate
    ```

3.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

## Usage

1.  **Start the application:**
    ```bash
    python bl4_editor.py
    ```

2.  **Load a save file:**
    *   Drag your `.sav` file (e.g., `1.sav` for a character or `profile.sav` for the player profile) into the application window.
    *   Alternatively, click the **"Load .sav File"** button and select the file.

3.  **Enter SteamID:**
    *   If the editor cannot automatically detect your 17-digit SteamID from the file path, you will be prompted to enter it manually. This is required for encryption and decryption.

4.  **Edit data:**
    *   Different tabs will be displayed depending on the file type (character or profile).
    *   **Character Save:**
        *   **Main Stats:** Change level, money, etc.
        *   **Weapons:** Select a weapon from the list to edit its stats and click "Apply Changes".
        *   **Collectibles:** Unlock all in-world collectibles.
    *   **Profile Save:**
        *   **Cosmetics:** Unlock all cosmetic items for specific categories or all at once.

5.  **Save changes:**
    *   Click the **"Save to .sav"** button.
    *   It is recommended to save the file under a new name to keep a backup of the original.

## File Structure

```
Borderlands4_SaveGame_Editor/
├── data/
│   ├── all_collectibles.txt  # List of all collectibles
│   └── all_cosmetics.csv     # List of all cosmetic items
├── bl4_editor.py             # Main application script
└── requirements.txt          # Python dependencies
```

---

### ⚠️ Disclaimer

*   **Always create a backup of your save files before editing them!**
*   Use this tool at your own risk. I am not responsible for corrupted save files or any potential consequences of using modified saves.