"""Отдельная проверка окружения ThreatScope с первого этапа."""

import sys

import matplotlib
import pandas
import requests


def main():
    print("ThreatScope | Этап 1")
    print("Python:", sys.version.split()[0])
    print("Интерпретатор:", sys.executable)
    print("requests:", requests.__version__)
    print("pandas:", pandas.__version__)
    print("matplotlib:", matplotlib.__version__)
    print("Библиотеки загружены. Окружение готово.")


if __name__ == "__main__":
    main()
