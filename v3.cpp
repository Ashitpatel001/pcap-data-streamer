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
        cout<<dec<<"Packet "<<pNum++<<":"<<endl;

        uint32_t ssec = buffer[i] | (buffer[i + 1] << 8) | (buffer[i + 2] << 16) | (buffer[i + 3] << 24);
        uint32_t msec = buffer[i + 4] | (buffer[i + 5] << 8) | (buffer[i + 6] << 16) | (buffer[i + 7] << 24);
        cout<<"  Timestamp: "<<ssec<<"."<<setw(6)<<setfill('0')<<msec<<"s"<< endl;

        uint32_t leni = buffer[i + 8] | (buffer[i + 9] << 8) | (buffer[i +10] << 16) | (buffer[i +11] << 24);
        i += 16;

        if(i+14>buffer.size()) break;

        cout<<"  Src MAC: ";
        for(int j=6; j < 12; j++){
            cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(buffer[i + j]);
            if(j<11) cout << ":";
        }
        cout<<endl;

        cout<<"  Dst MAC: ";
        for(int j = 0; j < 6; j++) {
            cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(buffer[i + j]);
            if(j<5) cout << ":";
        }

        uint16_t etherType = (buffer[i + 12] << 8) | buffer[i + 13];
        cout<<"\n  EtherType: 0x" <<hex<<etherType<<endl;

        if(etherType == 0x0800 && i+34 <= buffer.size()){
            cout<<"  Src IP: ";
            for(int j=26; j<30; j++){
                cout << dec << static_cast<int>(buffer[i + j]);
                if(j<29) cout << ".";
            }
            cout<<endl;

            cout<<"  Dst IP: ";
            for(int j=30; j<34; j++){
                cout << dec << static_cast<int>(buffer[i + j]);
                if(j<33) cout << ".";
            }
            cout<<endl;
        }
        
        cout<<endl;
        i+=leni;
    }

    return 0;
}
