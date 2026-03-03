#include<iostream>
#include<fstream>
#include<iomanip>
#include<vector>
#include<cstdint>
using namespace std;

int main() {
    ifstream file("test.pcap", ios::binary);

    if(!file){
        cerr<<"Error: Could not open the file."<<endl;
        return 1;
    }

    vector<unsigned char> buffer;
    unsigned char byte;
    while(file.read(reinterpret_cast<char*>(&byte), 1)){
        buffer.push_back(byte);
    }
    file.close();

    int i=24; 

    int pNum = 1;
    while(i+16+14<=buffer.size()){
        uint32_t leni = buffer[i + 8] | (buffer[i + 9] << 8) | (buffer[i +10] << 16) | (buffer[i +11] << 24);
        i += 16;

        if(i+14>buffer.size()) break;

        cout<<dec<<"Packet "<<pNum++<<":"<<endl;
        cout<<"  Src MAC: ";
        for(int j=6; j < 12; j++){
            cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(buffer[i + j]);
            if(j < 11) cout << ":";
        }
        cout<<"\n  Dst MAC: ";
        for(int j = 0; j < 6; j++) {
            cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(buffer[i + j]);
            if(j<5) cout << ":";
        }

        uint16_t etherType = (buffer[i + 12] << 8) | buffer[i + 13];
        cout<<"\n  EtherType: 0x" <<hex<<etherType<<endl;
        cout<<endl;

        i+=leni;
    }

    return 0;
}
