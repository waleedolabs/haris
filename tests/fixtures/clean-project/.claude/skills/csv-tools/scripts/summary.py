import csv, sys

def main(path):
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    print(f"{len(rows) - 1} rows, {len(rows[0])} columns")

if __name__ == "__main__":
    main(sys.argv[1])
